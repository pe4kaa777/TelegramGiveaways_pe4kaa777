import asyncio
import hashlib
import hmac
import json
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace
from urllib.parse import urlencode
from unittest.mock import AsyncMock, patch

import app
from fastapi.testclient import TestClient


class PrizeBotTests(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.original_db_path = app.DATABASE_PATH
        self.original_bot_token = app.BOT_TOKEN
        self.original_admin_ids = app.ADMIN_IDS
        self.original_webapp_url = app.WEBAPP_URL
        self.original_moderation_chat_id = app.MODERATION_CHAT_ID
        self.original_review_channel_id = app.REVIEW_CHANNEL_ID
        app.DATABASE_PATH = app.Path(self.temp_dir.name) / "test.sqlite3"
        app.BOT_TOKEN = "test-token"
        app.ADMIN_IDS = {"999"}
        app.WEBAPP_URL = "https://app.example.test"
        app.MODERATION_CHAT_ID = ""
        app.REVIEW_CHANNEL_ID = ""
        app.init_db()

    def tearDown(self):
        app.DATABASE_PATH = self.original_db_path
        app.BOT_TOKEN = self.original_bot_token
        app.ADMIN_IDS = self.original_admin_ids
        app.WEBAPP_URL = self.original_webapp_url
        app.MODERATION_CHAT_ID = self.original_moderation_chat_id
        app.REVIEW_CHANNEL_ID = self.original_review_channel_id
        self.temp_dir.cleanup()

    def signed_init_data(self, user, auth_date=None):
        values = {
            "auth_date": str(auth_date or int(datetime.now(timezone.utc).timestamp())),
            "user": json.dumps(user, separators=(",", ":")),
        }
        check_string = "\n".join(
            f"{key}={value}" for key, value in sorted(values.items())
        )
        secret_key = hmac.new(
            b"WebAppData", app.BOT_TOKEN.encode(), hashlib.sha256
        ).digest()
        values["hash"] = hmac.new(
            secret_key, check_string.encode(), hashlib.sha256
        ).hexdigest()
        return urlencode(values)

    def test_signed_telegram_user_is_verified(self):
        data = self.signed_init_data({"id": 12345, "username": "Winner"})
        self.assertEqual(app.validate_init_data(data), {"id": "12345", "username": "winner"})

    def test_admin_panel_and_assets_are_not_cached(self):
        client = TestClient(app.app)
        try:
            page = client.get("/")
            script = client.get("/static/app.js")
            health = client.get("/health")
            health_head = client.head("/health")
        finally:
            client.close()

        self.assertIn('id="proof-duration"', page.text)
        for response in (page, script):
            self.assertIn("no-store", response.headers["cache-control"])
        self.assertEqual(health.status_code, 200)
        self.assertEqual(health.text, "ok")
        self.assertEqual(health_head.status_code, 200)

    def test_username_prize_binds_to_id_and_is_hidden_after_expiration(self):
        expiration = (datetime.now(timezone.utc) + timedelta(minutes=5)).isoformat()
        with app.db_connection() as connection:
            connection.execute(
                """
                INSERT INTO prizes (username, voucher_url, expires_at, created_at)
                VALUES (?, ?, ?, ?)
                """,
                ("winner", "https://example.test/voucher", expiration, app.utc_now().isoformat()),
            )

        user = {"id": "12345", "username": "winner"}
        available = app.user_prizes(user)
        self.assertEqual(available[0]["voucher_url"], "https://example.test/voucher")
        with app.db_connection() as connection:
            self.assertEqual(
                connection.execute("SELECT telegram_id FROM prizes").fetchone()[0],
                "12345",
            )
            self.assertIsNone(
                connection.execute(
                    "SELECT first_delivered_at FROM prizes"
                ).fetchone()[0]
            )

        with app.db_connection() as connection:
            connection.execute(
                "UPDATE prizes SET expires_at = ?",
                ((datetime.now(timezone.utc) - timedelta(seconds=1)).isoformat(),),
            )
        expired = app.user_prizes(user)
        self.assertEqual(expired[0]["status"], "expired")
        self.assertIsNone(expired[0]["voucher_url"])

    def test_expired_telegram_init_data_is_rejected(self):
        old_date = int((datetime.now(timezone.utc) - timedelta(days=2)).timestamp())
        data = self.signed_init_data({"id": 12345}, old_date)
        with self.assertRaises(app.HTTPException) as error:
            app.validate_init_data(data)
        self.assertEqual(error.exception.status_code, 401)

    def test_proof_duration_parser_accepts_units_and_compound_values(self):
        self.assertEqual(app.parse_proof_duration("1h"), 3600)
        self.assertEqual(app.parse_proof_duration("60m"), 3600)
        self.assertEqual(app.parse_proof_duration("1h30m"), 5400)
        self.assertEqual(app.parse_proof_duration("2d 3h"), 183600)

        for invalid in ("0m", "90", "1x", "1h/60m", ""):
            with self.subTest(invalid=invalid):
                with self.assertRaises(app.HTTPException):
                    app.parse_proof_duration(invalid)

    def test_admin_prize_creation_saves_parsed_proof_duration(self):
        prize = app.PrizeInput(
            identifier_type="id",
            identifier="12345",
            voucher_url="https://example.test/voucher",
            expires_at=(datetime.now(timezone.utc) + timedelta(days=1)).isoformat(),
            proof_duration="1h30m",
        )

        with patch("app.admin_context"):
            app.create_prize(prize, SimpleNamespace())

        with app.db_connection() as connection:
            duration = connection.execute(
                "SELECT proof_duration_seconds FROM prizes"
            ).fetchone()[0]
        self.assertEqual(duration, 5400)

    def test_init_db_adds_default_duration_to_existing_tables(self):
        previous_path = app.DATABASE_PATH
        app.DATABASE_PATH = app.Path(self.temp_dir.name) / "legacy.sqlite3"
        try:
            with app.db_connection() as connection:
                connection.execute(
                    """
                    CREATE TABLE prizes (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        telegram_id TEXT,
                        username TEXT,
                        voucher_url TEXT NOT NULL,
                        expires_at TEXT NOT NULL,
                        created_at TEXT NOT NULL,
                        first_delivered_at TEXT
                    )
                    """
                )
                connection.execute(
                    """
                    CREATE TABLE prize_claims (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        token_hash TEXT NOT NULL UNIQUE,
                        prize_id INTEGER NOT NULL,
                        telegram_id TEXT NOT NULL,
                        username TEXT,
                        chat_id TEXT NOT NULL,
                        created_at TEXT NOT NULL,
                        clicked_at TEXT,
                        proof_deadline_at TEXT,
                        timeout_notified_at TEXT,
                        status TEXT NOT NULL DEFAULT 'issued'
                    )
                    """
                )
                connection.execute(
                    """
                    INSERT INTO prizes
                        (telegram_id, voucher_url, expires_at, created_at)
                    VALUES (?, ?, ?, ?)
                    """,
                    ("12345", "https://example.test/voucher", "2030-01-01T00:00:00+00:00", "2026-01-01T00:00:00+00:00"),
                )
                connection.execute(
                    """
                    INSERT INTO prize_claims
                        (token_hash, prize_id, telegram_id, chat_id, created_at)
                    VALUES (?, 1, ?, ?, ?)
                    """,
                    ("legacy-token", "12345", "12345", "2026-01-01T00:00:00+00:00"),
                )

            app.init_db()

            with app.db_connection() as connection:
                prize_duration = connection.execute(
                    "SELECT proof_duration_seconds FROM prizes"
                ).fetchone()[0]
                claim_duration = connection.execute(
                    "SELECT proof_duration_seconds FROM prize_claims"
                ).fetchone()[0]
            self.assertEqual(prize_duration, 3600)
            self.assertEqual(claim_duration, 3600)
        finally:
            app.DATABASE_PATH = previous_path

    def test_start_button_sends_prize_link_and_video_instructions(self):
        expiration = (datetime.now(timezone.utc) + timedelta(minutes=5)).isoformat()
        with app.db_connection() as connection:
            connection.execute(
                """
                INSERT INTO prizes
                    (telegram_id, voucher_url, expires_at, created_at,
                     proof_duration_seconds)
                VALUES (?, ?, ?, ?, ?)
                """,
                (
                    "12345",
                    "https://example.test/voucher",
                    expiration,
                    app.utc_now().isoformat(),
                    5400,
                ),
            )
        message = SimpleNamespace(
            reply_text=AsyncMock(return_value=SimpleNamespace(message_id=54321))
        )
        update = SimpleNamespace(
            effective_user=SimpleNamespace(id=12345, username="winner"),
            effective_chat=SimpleNamespace(id=12345, type="private"),
            effective_message=message,
        )

        asyncio.run(app.handle_start(update, SimpleNamespace()))

        message.reply_text.assert_awaited_once()
        kwargs = message.reply_text.await_args.kwargs
        claim_button = kwargs["reply_markup"].inline_keyboard[0][0]
        self.assertEqual(claim_button.text, "Получить приз")
        self.assertTrue(claim_button.callback_data.startswith("claim:"))
        self.assertTrue(claim_button.callback_data.endswith(":get"))
        with app.db_connection() as connection:
            self.assertIsNotNone(
                connection.execute(
                    "SELECT first_delivered_at FROM prizes"
                ).fetchone()[0]
            )
            delivery = connection.execute(
                "SELECT chat_id, message_id, expires_at FROM prize_deliveries"
            ).fetchone()
            self.assertEqual(delivery["chat_id"], "12345")
            self.assertEqual(delivery["message_id"], 54321)
            self.assertEqual(delivery["expires_at"], expiration)

        query = SimpleNamespace(
            data=claim_button.callback_data,
            from_user=SimpleNamespace(id=12345),
            message=SimpleNamespace(
                chat=SimpleNamespace(id=12345, type="private")
            ),
            answer=AsyncMock(),
            edit_message_text=AsyncMock(),
        )
        link_message = SimpleNamespace(message_id=54322)
        bot = SimpleNamespace(send_message=AsyncMock(return_value=link_message))
        asyncio.run(
            app.handle_callback(
                SimpleNamespace(callback_query=query),
                SimpleNamespace(bot=bot),
            )
        )

        query.answer.assert_awaited_once()
        query.edit_message_text.assert_awaited_once()
        bot.send_message.assert_awaited_once()
        sent_text = bot.send_message.await_args.kwargs["text"]
        self.assertIn("https://example.test/voucher", sent_text)
        self.assertIn("видео-доказательство", sent_text)
        self.assertIn("в течение 1 ч 30 мин", sent_text)
        with app.db_connection() as connection:
            claim = connection.execute(
                "SELECT clicked_at, proof_deadline_at, status FROM prize_claims"
            ).fetchone()
            deliveries = connection.execute(
                "SELECT message_id FROM prize_deliveries ORDER BY id"
            ).fetchall()
        clicked_at = datetime.fromisoformat(claim["clicked_at"])
        deadline = datetime.fromisoformat(claim["proof_deadline_at"])
        self.assertEqual(claim["status"], "waiting_video")
        self.assertEqual(deadline - clicked_at, timedelta(minutes=90))
        self.assertEqual(
            [row["message_id"] for row in deliveries], [54321, 54322]
        )

    def test_start_does_not_send_expired_voucher(self):
        expiration = (datetime.now(timezone.utc) - timedelta(seconds=1)).isoformat()
        with app.db_connection() as connection:
            connection.execute(
                """
                INSERT INTO prizes (telegram_id, voucher_url, expires_at, created_at)
                VALUES (?, ?, ?, ?)
                """,
                ("12345", "https://example.test/expired", expiration, app.utc_now().isoformat()),
            )
        message = SimpleNamespace(reply_text=AsyncMock())
        update = SimpleNamespace(
            effective_user=SimpleNamespace(id=12345, username="winner"),
            effective_chat=SimpleNamespace(id=12345, type="private"),
            effective_message=message,
        )

        asyncio.run(app.handle_start(update, SimpleNamespace()))

        message.reply_text.assert_awaited_once_with(
            "Срок получения вашего приза истёк."
        )

    def test_expired_delivery_message_is_replaced_and_keyboard_removed(self):
        expiration = (datetime.now(timezone.utc) - timedelta(seconds=1)).isoformat()
        with app.db_connection() as connection:
            cursor = connection.execute(
                """
                INSERT INTO prize_deliveries (chat_id, message_id, expires_at)
                VALUES (?, ?, ?)
                """,
                ("12345", 54321, expiration),
            )
        bot = SimpleNamespace(edit_message_text=AsyncMock())

        asyncio.run(app.expire_due_deliveries(bot))

        bot.edit_message_text.assert_awaited_once()
        kwargs = bot.edit_message_text.await_args.kwargs
        self.assertEqual(kwargs["chat_id"], 12345)
        self.assertEqual(kwargs["message_id"], 54321)
        self.assertEqual(kwargs["text"], app.EXPIRED_MESSAGE_TEXT)
        self.assertEqual(len(kwargs["reply_markup"].inline_keyboard), 0)
        with app.db_connection() as connection:
            self.assertIsNotNone(
                connection.execute(
                    "SELECT expired_at FROM prize_deliveries WHERE id = ?",
                    (cursor.lastrowid,),
                ).fetchone()[0]
            )

    def test_claim_link_records_click_and_starts_one_hour_deadline_once(self):
        expiration = (datetime.now(timezone.utc) + timedelta(hours=2)).isoformat()
        with app.db_connection() as connection:
            cursor = connection.execute(
                """
                INSERT INTO prizes (telegram_id, voucher_url, expires_at, created_at)
                VALUES (?, ?, ?, ?)
                """,
                ("12345", "https://example.test/voucher", expiration, app.utc_now().isoformat()),
            )
        token = app.create_claim_link(cursor.lastrowid, "12345", "winner", 12345)

        response = app.claim_redirect(token)
        self.assertEqual(response.status_code, 302)
        self.assertEqual(response.headers["location"], "https://example.test/voucher")
        with app.db_connection() as connection:
            claim = connection.execute(
                "SELECT clicked_at, proof_deadline_at, status FROM prize_claims"
            ).fetchone()
        clicked_at = datetime.fromisoformat(claim["clicked_at"])
        deadline = datetime.fromisoformat(claim["proof_deadline_at"])
        self.assertEqual(claim["status"], "waiting_video")
        self.assertEqual(deadline - clicked_at, timedelta(hours=1))

        app.register_claim_click(token)
        with app.db_connection() as connection:
            repeated = connection.execute(
                "SELECT clicked_at, proof_deadline_at FROM prize_claims"
            ).fetchone()
        self.assertEqual(repeated["clicked_at"], claim["clicked_at"])
        self.assertEqual(repeated["proof_deadline_at"], claim["proof_deadline_at"])

    def test_claim_button_cannot_be_used_by_another_telegram_user(self):
        expiration = (datetime.now(timezone.utc) + timedelta(hours=2)).isoformat()
        with app.db_connection() as connection:
            cursor = connection.execute(
                """
                INSERT INTO prizes (telegram_id, voucher_url, expires_at, created_at)
                VALUES (?, ?, ?, ?)
                """,
                ("12345", "https://example.test/voucher", expiration, app.utc_now().isoformat()),
            )
        token = app.create_claim_link(cursor.lastrowid, "12345", "winner", 12345)

        with self.assertRaises(app.HTTPException) as error:
            app.register_claim_click(token, "999")

        self.assertEqual(error.exception.status_code, 403)
        with app.db_connection() as connection:
            clicked_at = connection.execute(
                "SELECT clicked_at FROM prize_claims"
            ).fetchone()[0]
        self.assertIsNone(clicked_at)

    def test_video_is_forwarded_to_moderators_with_admin_actions(self):
        expiration = (datetime.now(timezone.utc) + timedelta(hours=2)).isoformat()
        with app.db_connection() as connection:
            cursor = connection.execute(
                """
                INSERT INTO prizes (telegram_id, voucher_url, expires_at, created_at)
                VALUES (?, ?, ?, ?)
                """,
                ("12345", "https://example.test/voucher", expiration, app.utc_now().isoformat()),
            )
        token = app.create_claim_link(cursor.lastrowid, "12345", "winner", 12345)
        app.register_claim_click(token)
        message = SimpleNamespace(
            chat_id=12345,
            message_id=987,
            reply_text=AsyncMock(),
        )
        update = SimpleNamespace(
            effective_user=SimpleNamespace(id=12345, username="winner"),
            effective_chat=SimpleNamespace(id=12345, type="private"),
            effective_message=message,
        )
        context = SimpleNamespace(
            bot=SimpleNamespace(
                copy_message=AsyncMock(return_value=SimpleNamespace(message_id=654))
            )
        )

        asyncio.run(app.handle_video(update, context))

        context.bot.copy_message.assert_awaited_once()
        forwarded = context.bot.copy_message.await_args.kwargs
        self.assertEqual(forwarded["chat_id"], "999")
        self.assertIn("@pe4kaa777", forwarded["caption"])
        self.assertEqual(
            forwarded["reply_markup"].inline_keyboard[0][0].callback_data,
            "proof:1:publish",
        )
        with app.db_connection() as connection:
            proof = connection.execute(
                "SELECT status, moderation_message_id FROM proof_submissions"
            ).fetchone()
            claim = connection.execute("SELECT status FROM prize_claims").fetchone()
        self.assertEqual(proof["status"], "pending")
        self.assertEqual(proof["moderation_message_id"], 654)
        self.assertEqual(claim["status"], "review")

    def test_video_is_published_only_after_winner_consent(self):
        expiration = (datetime.now(timezone.utc) + timedelta(hours=2)).isoformat()
        with app.db_connection() as connection:
            cursor = connection.execute(
                """
                INSERT INTO prizes (telegram_id, voucher_url, expires_at, created_at)
                VALUES (?, ?, ?, ?)
                """,
                ("12345", "https://example.test/voucher", expiration, app.utc_now().isoformat()),
            )
        token = app.create_claim_link(cursor.lastrowid, "12345", "winner", 12345)
        app.register_claim_click(token)
        with app.db_connection() as connection:
            claim_id = connection.execute(
                "SELECT id FROM prize_claims"
            ).fetchone()["id"]
        submission_id = app.create_proof_submission(
            claim_id, 12345, 987, "999", False
        )
        app.mark_submission_forwarded(submission_id, 654)
        app.REVIEW_CHANNEL_ID = "@reviews"

        bot = SimpleNamespace(
            send_message=AsyncMock(),
            copy_message=AsyncMock(return_value=SimpleNamespace(message_id=321)),
        )
        context = SimpleNamespace(bot=bot)
        moderator_query = SimpleNamespace(
            from_user=SimpleNamespace(id=999),
            answer=AsyncMock(),
            edit_message_reply_markup=AsyncMock(),
        )
        moderator_update = SimpleNamespace(callback_query=moderator_query)

        asyncio.run(
            app.handle_proof_callback(
                moderator_update, context, submission_id, "publish"
            )
        )

        bot.send_message.assert_awaited_once()
        consent_prompt = bot.send_message.await_args.kwargs
        self.assertEqual(consent_prompt["chat_id"], "12345")
        consent_button = consent_prompt["reply_markup"].inline_keyboard[0][0]
        self.assertEqual(
            consent_button.callback_data, f"consent:{submission_id}:yes"
        )
        bot.copy_message.assert_not_awaited()

        winner_query = SimpleNamespace(
            from_user=SimpleNamespace(id=12345),
            answer=AsyncMock(),
            edit_message_text=AsyncMock(),
        )
        winner_update = SimpleNamespace(callback_query=winner_query)
        asyncio.run(
            app.handle_consent_callback(
                winner_update, context, submission_id, "yes"
            )
        )

        bot.copy_message.assert_awaited_once()
        published = bot.copy_message.await_args.kwargs
        self.assertEqual(published["chat_id"], "@reviews")
        self.assertEqual(
            published["caption"], "Видео-пруф от @winner (ID 12345)"
        )
        self.assertIn(
            "Видео-пруф от @winner (ID 12345) опубликовано.",
            bot.send_message.await_args_list[-1].kwargs["text"],
        )
        with app.db_connection() as connection:
            proof_status = connection.execute(
                "SELECT status FROM proof_submissions"
            ).fetchone()[0]
            claim_status = connection.execute(
                "SELECT status FROM prize_claims"
            ).fetchone()[0]
        self.assertEqual(proof_status, "published")
        self.assertEqual(claim_status, "published")

    def test_only_configured_admin_can_use_moderation_buttons(self):
        with app.db_connection() as connection:
            connection.execute(
                """
                INSERT INTO prize_claims
                    (token_hash, prize_id, telegram_id, chat_id, created_at, status)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                ("token-hash", 1, "12345", "12345", app.utc_now().isoformat(), "review"),
            )
            connection.execute(
                """
                INSERT INTO proof_submissions
                    (claim_id, source_chat_id, source_message_id, received_at,
                     is_late, moderation_chat_id, status)
                VALUES (1, ?, ?, ?, 0, ?, 'pending')
                """,
                ("12345", 987, app.utc_now().isoformat(), "999"),
            )
        query = SimpleNamespace(
            data="proof:1:ignore",
            from_user=SimpleNamespace(id=12345),
            answer=AsyncMock(),
            edit_message_reply_markup=AsyncMock(),
        )
        update = SimpleNamespace(callback_query=query)
        context = SimpleNamespace(bot=SimpleNamespace())

        asyncio.run(app.handle_callback(update, context))

        query.answer.assert_awaited_once()
        query.edit_message_reply_markup.assert_not_awaited()
        with app.db_connection() as connection:
            status = connection.execute(
                "SELECT status FROM proof_submissions"
            ).fetchone()[0]
        self.assertEqual(status, "pending")

    def test_resend_uses_the_prize_proof_duration(self):
        now = app.utc_now()
        with app.db_connection() as connection:
            connection.execute(
                """
                INSERT INTO prize_claims
                    (token_hash, prize_id, telegram_id, username, chat_id, created_at,
                     proof_duration_seconds, status)
                VALUES (?, 1, ?, ?, ?, ?, ?, 'review')
                """,
                (
                    "resend-token",
                    "12345",
                    "winner",
                    "12345",
                    now.isoformat(),
                    5400,
                ),
            )
            connection.execute(
                """
                INSERT INTO proof_submissions
                    (claim_id, source_chat_id, source_message_id, received_at,
                     is_late, moderation_chat_id, status)
                VALUES (1, ?, ?, ?, 0, ?, 'pending')
                """,
                ("12345", 987, now.isoformat(), "999"),
            )
        query = SimpleNamespace(
            from_user=SimpleNamespace(id=999),
            answer=AsyncMock(),
            edit_message_reply_markup=AsyncMock(),
        )
        context = SimpleNamespace(bot=SimpleNamespace(send_message=AsyncMock()))

        asyncio.run(
            app.handle_proof_callback(
                SimpleNamespace(callback_query=query),
                context,
                1,
                "resend",
            )
        )

        requested = context.bot.send_message.await_args.kwargs
        self.assertIn("в течение 1 ч 30 мин", requested["text"])
        with app.db_connection() as connection:
            claim = connection.execute(
                "SELECT proof_deadline_at, proof_duration_seconds FROM prize_claims"
            ).fetchone()
        deadline = datetime.fromisoformat(claim["proof_deadline_at"])
        self.assertEqual(claim["proof_duration_seconds"], 5400)
        self.assertAlmostEqual(
            (deadline - now).total_seconds(), 5400, delta=2
        )

    def test_support_command_activates_and_forwards_messages(self):
        message = SimpleNamespace(
            text="/support",
            chat_id=12345,
            message_id=987,
            reply_text=AsyncMock(),
            video=None,
            document=None,
            reply_to_message=None,
        )
        update = SimpleNamespace(
            effective_user=SimpleNamespace(id=12345, username="winner"),
            effective_chat=SimpleNamespace(id=12345, type="private"),
            effective_message=message,
        )

        asyncio.run(app.handle_support_command(update, SimpleNamespace()))

        message.reply_text.assert_awaited_once()
        thread = app.get_support_thread("12345")
        self.assertEqual(thread["active"], 1)

        forwarded_message = SimpleNamespace(
            text="Здравствуйте!",
            chat_id=12345,
            message_id=988,
            reply_text=AsyncMock(),
            video=None,
            document=None,
            reply_to_message=None,
        )
        forwarded_update = SimpleNamespace(
            effective_user=SimpleNamespace(id=12345, username="winner"),
            effective_chat=SimpleNamespace(id=12345, type="private"),
            effective_message=forwarded_message,
        )
        context = SimpleNamespace(
            bot=SimpleNamespace(
                copy_message=AsyncMock(
                    side_effect=[
                        SimpleNamespace(message_id=654),
                        SimpleNamespace(message_id=655),
                    ]
                ),
                send_message=AsyncMock(
                    return_value=SimpleNamespace(message_id=656)
                ),
            )
        )

        asyncio.run(app.handle_support_message(forwarded_update, context))

        self.assertEqual(context.bot.copy_message.await_count, 1)
        copy_kwargs = context.bot.copy_message.await_args.kwargs
        self.assertEqual(copy_kwargs["chat_id"], 999)
        self.assertEqual(copy_kwargs["from_chat_id"], 12345)
        context.bot.send_message.assert_awaited_once()
        info_text = context.bot.send_message.await_args.kwargs["text"]
        self.assertIn("@winner", info_text)
        self.assertIn("ID 12345", info_text)

    def test_supportstop_command_deactivates_support(self):
        app.set_support_active("12345", 12345, "winner", True)
        message = SimpleNamespace(
            text="/supportstop",
            reply_text=AsyncMock(),
        )
        update = SimpleNamespace(
            effective_user=SimpleNamespace(id=12345, username="winner"),
            effective_chat=SimpleNamespace(id=12345, type="private"),
            effective_message=message,
        )

        asyncio.run(app.handle_support_stop_command(update, SimpleNamespace()))

        message.reply_text.assert_awaited_once_with(
            "Режим техподдержки выключен."
        )
        thread = app.get_support_thread("12345")
        self.assertEqual(thread["active"], 0)

    def test_admin_reply_is_copied_to_support_user_without_forward_marker(self):
        app.set_support_active("12345", 12345, "winner", True)
        app.save_support_message(
            "12345",
            "winner",
            12345,
            988,
            "999",
            654,
            656,
        )
        admin_reply = SimpleNamespace(
            chat_id=999,
            message_id=657,
            text="Мы получили ваш запрос.",
            reply_text=AsyncMock(),
            video=None,
            document=None,
            reply_to_message=SimpleNamespace(message_id=654),
        )
        update = SimpleNamespace(
            effective_user=SimpleNamespace(id=999, username="admin"),
            effective_chat=SimpleNamespace(id=999, type="private"),
            effective_message=admin_reply,
        )
        context = SimpleNamespace(
            bot=SimpleNamespace(
                copy_message=AsyncMock(
                    return_value=SimpleNamespace(message_id=658)
                )
            )
        )

        asyncio.run(app.handle_support_message(update, context))

        context.bot.copy_message.assert_awaited_once_with(
            chat_id=12345,
            from_chat_id=999,
            message_id=657,
        )
        admin_reply.reply_text.assert_awaited_once_with(
            "Ответ отправлен пользователю."
        )

    def test_support_rejects_reply_from_unconfigured_user(self):
        app.set_support_active("12345", 12345, "winner", True)
        app.save_support_message(
            "12345",
            "winner",
            12345,
            988,
            "999",
            654,
            656,
        )
        admin_reply = SimpleNamespace(
            chat_id=888,
            message_id=657,
            text="Чужой ответ",
            reply_text=AsyncMock(),
            video=None,
            document=None,
            reply_to_message=SimpleNamespace(message_id=654),
        )
        update = SimpleNamespace(
            effective_user=SimpleNamespace(id=888, username=None),
            effective_chat=SimpleNamespace(id=888, type="private"),
            effective_message=admin_reply,
        )
        context = SimpleNamespace(
            bot=SimpleNamespace(copy_message=AsyncMock())
        )

        asyncio.run(app.handle_support_message(update, context))

        context.bot.copy_message.assert_not_awaited()

    def test_missing_video_after_one_hour_notifies_admin(self):
        with app.db_connection() as connection:
            connection.execute(
                """
                INSERT INTO prize_claims
                    (token_hash, prize_id, telegram_id, username, chat_id, created_at,
                     clicked_at, proof_deadline_at, proof_duration_seconds, status)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'waiting_video')
                """,
                (
                    "token-hash",
                    1,
                    "12345",
                    "winner",
                    "12345",
                    app.utc_now().isoformat(),
                    (app.utc_now() - timedelta(hours=1, minutes=31)).isoformat(),
                    (app.utc_now() - timedelta(minutes=1)).isoformat(),
                    5400,
                ),
            )
        bot = SimpleNamespace(send_message=AsyncMock())

        asyncio.run(app.notify_missing_proof(bot))

        bot.send_message.assert_awaited_once()
        notification = bot.send_message.await_args.kwargs
        self.assertEqual(notification["chat_id"], "999")
        self.assertIn("@pe4kaa777", notification["text"])
        self.assertIn("1 ч 30 мин", notification["text"])
        with app.db_connection() as connection:
            notified = connection.execute(
                "SELECT timeout_notified_at FROM prize_claims"
            ).fetchone()[0]
        self.assertIsNotNone(notified)


if __name__ == "__main__":
    unittest.main()
