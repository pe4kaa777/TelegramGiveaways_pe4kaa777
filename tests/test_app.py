import hashlib
import hmac
import json
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace
from urllib.parse import urlencode
from unittest.mock import AsyncMock

import app


class PrizeBotTests(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.original_db_path = app.DATABASE_PATH
        self.original_bot_token = app.BOT_TOKEN
        app.DATABASE_PATH = app.Path(self.temp_dir.name) / "test.sqlite3"
        app.BOT_TOKEN = "test-token"
        app.init_db()

    def tearDown(self):
        app.DATABASE_PATH = self.original_db_path
        app.BOT_TOKEN = self.original_bot_token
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

    def test_start_replies_with_winner_link_in_bot_chat(self):
        expiration = (datetime.now(timezone.utc) + timedelta(minutes=5)).isoformat()
        with app.db_connection() as connection:
            connection.execute(
                """
                INSERT INTO prizes (telegram_id, voucher_url, expires_at, created_at)
                VALUES (?, ?, ?, ?)
                """,
                ("12345", "https://example.test/voucher", expiration, app.utc_now().isoformat()),
            )
        message = SimpleNamespace(
            reply_text=AsyncMock(return_value=SimpleNamespace(message_id=54321))
        )
        update = SimpleNamespace(
            effective_user=SimpleNamespace(id=12345, username="winner"),
            effective_chat=SimpleNamespace(id=12345),
            effective_message=message,
        )

        import asyncio

        asyncio.run(app.handle_start(update, SimpleNamespace()))

        message.reply_text.assert_awaited_once()
        kwargs = message.reply_text.await_args.kwargs
        self.assertEqual(
            kwargs["reply_markup"].inline_keyboard[0][0].url,
            "https://example.test/voucher",
        )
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
            effective_chat=SimpleNamespace(id=12345),
            effective_message=message,
        )

        import asyncio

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

        import asyncio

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


if __name__ == "__main__":
    unittest.main()
