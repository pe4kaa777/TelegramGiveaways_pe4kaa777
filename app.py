import asyncio
import hashlib
import hmac
import json
import logging
import os
import re
import secrets
import sqlite3
import sys
from contextlib import asynccontextmanager, contextmanager
from datetime import datetime, timedelta, timezone
from html import escape
from pathlib import Path
from typing import Optional
from urllib.parse import parse_qsl

from fastapi import FastAPI, Header, HTTPException, Request
from fastapi.responses import FileResponse, PlainTextResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field


ROOT = Path(__file__).resolve().parent
try:
    from dotenv import load_dotenv

    load_dotenv(ROOT / ".env")
except ImportError:
    pass

DATABASE_PATH = Path(
    os.getenv("DATABASE_PATH") or str(ROOT / "data" / "prizes.sqlite3")
)
BOT_TOKEN = os.getenv("BOT_TOKEN", "")
WEBAPP_URL = os.getenv("WEBAPP_URL") or os.getenv("RENDER_EXTERNAL_URL", "")
ADMIN_IDS = {
    item.strip() for item in os.getenv("ADMIN_IDS", "").split(",") if item.strip()
}
ADMIN_PASSWORD_HASH = os.getenv("ADMIN_PASSWORD_HASH", "")
MODERATION_CHAT_ID = os.getenv("MODERATION_CHAT_ID", "").strip()
REVIEW_CHANNEL_ID = os.getenv("REVIEW_CHANNEL_ID", "").strip()
ADMIN_USERNAME = "pe4kaa777"
INIT_DATA_MAX_AGE_SECONDS = 24 * 60 * 60
MESSAGE_EXPIRY_POLL_SECONDS = 5
DEFAULT_PROOF_DURATION_SECONDS = 60 * 60
PROOF_DURATION_PATTERN = re.compile(r"(?:\s*\d+\s*[smhd]\s*)+", re.IGNORECASE)
PROOF_DURATION_PART_PATTERN = re.compile(r"(\d+)\s*([smhd])", re.IGNORECASE)
EXPIRED_MESSAGE_TEXT = "Время показа сообщения истекло."
logger = logging.getLogger(__name__)


def hash_admin_password(password: str) -> str:
    salt = secrets.token_hex(16)
    digest = hashlib.pbkdf2_hmac(
        "sha256", password.encode("utf-8"), bytes.fromhex(salt), 310_000
    )
    return f"pbkdf2_sha256$310000${salt}${digest.hex()}"


def verify_admin_password(password: str, encoded: str) -> bool:
    try:
        algorithm, rounds, salt, expected = encoded.split("$")
        if algorithm != "pbkdf2_sha256":
            return False
        actual = hashlib.pbkdf2_hmac(
            "sha256", password.encode("utf-8"), bytes.fromhex(salt), int(rounds)
        ).hex()
        return hmac.compare_digest(actual, expected)
    except (ValueError, TypeError):
        return False


def validate_init_data(init_data: str) -> dict:
    if not BOT_TOKEN:
        raise HTTPException(status_code=503, detail="Telegram bot is not configured")
    try:
        pairs = parse_qsl(init_data, keep_blank_values=True, strict_parsing=True)
        if len(dict(pairs)) != len(pairs):
            raise ValueError("duplicate fields")
        values = dict(pairs)
        supplied_hash = values.pop("hash")
        auth_date = int(values["auth_date"])
        user = json.loads(values["user"])
        user_id = str(int(user["id"]))
    except (ValueError, KeyError, TypeError, json.JSONDecodeError):
        raise HTTPException(status_code=401, detail="Invalid Telegram authorization")

    data_check_string = "\n".join(
        f"{key}={value}" for key, value in sorted(values.items())
    )
    secret_key = hmac.new(
        b"WebAppData", BOT_TOKEN.encode("utf-8"), hashlib.sha256
    ).digest()
    expected_hash = hmac.new(
        secret_key, data_check_string.encode("utf-8"), hashlib.sha256
    ).hexdigest()
    now = int(datetime.now(timezone.utc).timestamp())
    if (
        not hmac.compare_digest(expected_hash, supplied_hash)
        or auth_date > now + 60
        or now - auth_date > INIT_DATA_MAX_AGE_SECONDS
    ):
        raise HTTPException(status_code=401, detail="Invalid or expired Telegram authorization")

    username = user.get("username")
    return {
        "id": user_id,
        "username": username.lower() if isinstance(username, str) else None,
    }


def connect_db() -> sqlite3.Connection:
    DATABASE_PATH.parent.mkdir(parents=True, exist_ok=True)
    connection = sqlite3.connect(DATABASE_PATH, timeout=10)
    connection.row_factory = sqlite3.Row
    connection.execute("PRAGMA foreign_keys = ON")
    return connection


@contextmanager
def db_connection():
    connection = connect_db()
    try:
        with connection:
            yield connection
    finally:
        connection.close()


def init_db() -> None:
    with db_connection() as connection:
        connection.execute(
            """
            CREATE TABLE IF NOT EXISTS prizes (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                telegram_id TEXT,
                username TEXT,
                voucher_url TEXT NOT NULL,
                expires_at TEXT NOT NULL,
                proof_duration_seconds INTEGER NOT NULL DEFAULT 3600,
                created_at TEXT NOT NULL,
                first_delivered_at TEXT
            )
            """
        )
        prize_columns = {
            row["name"] for row in connection.execute("PRAGMA table_info(prizes)")
        }
        if "proof_duration_seconds" not in prize_columns:
            connection.execute(
                """
                ALTER TABLE prizes
                ADD COLUMN proof_duration_seconds INTEGER NOT NULL DEFAULT 3600
                """
            )
        connection.execute(
            """
            CREATE INDEX IF NOT EXISTS prizes_telegram_id_idx
            ON prizes (telegram_id)
            """
        )
        connection.execute(
            """
            CREATE INDEX IF NOT EXISTS prizes_username_idx
            ON prizes (username)
            """
        )
        connection.execute(
            """
            CREATE TABLE IF NOT EXISTS prize_deliveries (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                chat_id TEXT NOT NULL,
                message_id INTEGER NOT NULL,
                expires_at TEXT NOT NULL,
                expired_at TEXT
            )
            """
        )
        connection.execute(
            """
            CREATE INDEX IF NOT EXISTS prize_deliveries_expiry_idx
            ON prize_deliveries (expires_at, expired_at)
            """
        )
        connection.execute(
            """
            CREATE TABLE IF NOT EXISTS prize_claims (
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
                proof_duration_seconds INTEGER NOT NULL DEFAULT 3600,
                status TEXT NOT NULL DEFAULT 'issued'
            )
            """
        )
        claim_columns = {
            row["name"]
            for row in connection.execute("PRAGMA table_info(prize_claims)")
        }
        if "proof_duration_seconds" not in claim_columns:
            connection.execute(
                """
                ALTER TABLE prize_claims
                ADD COLUMN proof_duration_seconds INTEGER NOT NULL DEFAULT 3600
                """
            )
        connection.execute(
            """
            CREATE INDEX IF NOT EXISTS prize_claims_pending_proof_idx
            ON prize_claims (telegram_id, status, clicked_at)
            """
        )
        connection.execute(
            """
            CREATE INDEX IF NOT EXISTS prize_claims_deadline_idx
            ON prize_claims (proof_deadline_at, timeout_notified_at)
            """
        )
        connection.execute(
            """
            CREATE TABLE IF NOT EXISTS proof_submissions (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                claim_id INTEGER NOT NULL,
                source_chat_id TEXT NOT NULL,
                source_message_id INTEGER NOT NULL,
                received_at TEXT NOT NULL,
                is_late INTEGER NOT NULL,
                moderation_chat_id TEXT NOT NULL,
                moderation_message_id INTEGER,
                status TEXT NOT NULL DEFAULT 'forwarding',
                FOREIGN KEY (claim_id) REFERENCES prize_claims(id)
            )
            """
        )
        connection.execute(
            """
            CREATE INDEX IF NOT EXISTS proof_submissions_claim_idx
            ON proof_submissions (claim_id, status)
            """
        )
        connection.execute(
            """
            CREATE TABLE IF NOT EXISTS support_threads (
                user_id TEXT PRIMARY KEY,
                username TEXT,
                chat_id TEXT NOT NULL,
                active INTEGER NOT NULL DEFAULT 1,
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL
            )
            """
        )
        connection.execute(
            """
            CREATE TABLE IF NOT EXISTS support_messages (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id TEXT NOT NULL,
                username TEXT,
                source_chat_id TEXT NOT NULL,
                source_message_id INTEGER NOT NULL,
                admin_chat_id TEXT NOT NULL,
                admin_message_id INTEGER NOT NULL,
                admin_info_message_id INTEGER,
                created_at TEXT NOT NULL,
                FOREIGN KEY (user_id) REFERENCES support_threads(user_id)
            )
            """
        )
        connection.execute(
            """
            CREATE INDEX IF NOT EXISTS support_messages_admin_reply_idx
            ON support_messages (admin_chat_id, admin_message_id)
            """
        )
        connection.execute(
            """
            CREATE INDEX IF NOT EXISTS support_messages_info_reply_idx
            ON support_messages (admin_chat_id, admin_info_message_id)
            """
        )


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


def parse_expiration(value: str) -> datetime:
    try:
        expiration = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except (TypeError, ValueError):
        raise HTTPException(status_code=422, detail="Invalid expiration date")
    if expiration.tzinfo is None:
        raise HTTPException(status_code=422, detail="Expiration must include a timezone")
    expiration = expiration.astimezone(timezone.utc)
    if expiration <= utc_now():
        raise HTTPException(status_code=422, detail="Expiration must be in the future")
    return expiration


def parse_proof_duration(value: str) -> int:
    value = value.strip()
    if (
        not value
        or len(value) > 32
        or not PROOF_DURATION_PATTERN.fullmatch(value)
    ):
        raise HTTPException(
            status_code=422,
            detail="Укажите срок как 1h, 60m или 1h30m (допустимы s, m, h, d).",
        )

    multipliers = {"s": 1, "m": 60, "h": 60 * 60, "d": 24 * 60 * 60}
    seconds = sum(
        int(amount) * multipliers[unit.lower()]
        for amount, unit in PROOF_DURATION_PART_PATTERN.findall(value)
    )
    if seconds <= 0:
        raise HTTPException(
            status_code=422, detail="Срок на видео-доказательство должен быть больше нуля."
        )
    try:
        timedelta(seconds=seconds)
    except OverflowError:
        raise HTTPException(status_code=422, detail="Указан слишком большой срок.")
    return seconds


def format_proof_duration(seconds: int) -> str:
    parts = []
    for unit_seconds, suffix in (
        (24 * 60 * 60, "дн."),
        (60 * 60, "ч"),
        (60, "мин"),
        (1, "с"),
    ):
        amount, seconds = divmod(seconds, unit_seconds)
        if amount:
            parts.append(f"{amount} {suffix}")
    return " ".join(parts)


class PrizeInput(BaseModel):
    identifier_type: str
    identifier: str = Field(min_length=1, max_length=100)
    voucher_url: str = Field(min_length=8, max_length=2048)
    expires_at: str
    proof_duration: str = Field(default="1h", min_length=1, max_length=32)


def user_prizes(user: dict) -> list:
    now = utc_now()
    with db_connection() as connection:
        connection.execute("BEGIN IMMEDIATE")
        if user["username"]:
            connection.execute(
                """
                UPDATE prizes SET telegram_id = ?
                WHERE telegram_id IS NULL AND username = ?
                """,
                (user["id"], user["username"]),
            )
        rows = connection.execute(
            "SELECT * FROM prizes WHERE telegram_id = ? ORDER BY id DESC",
            (user["id"],),
        ).fetchall()
        result = []
        for row in rows:
            expiration = datetime.fromisoformat(row["expires_at"])
            available = now < expiration
            result.append(
                {
                    "id": row["id"],
                    "status": "available" if available else "expired",
                    "expires_at": row["expires_at"],
                    "voucher_url": row["voucher_url"] if available else None,
                    "proof_duration_seconds": row["proof_duration_seconds"],
                }
            )
        return result


def create_claim_link(
    prize_id: int,
    telegram_id: str,
    username: Optional[str],
    chat_id: int,
    proof_duration_seconds: int = DEFAULT_PROOF_DURATION_SECONDS,
) -> str:
    token = secrets.token_urlsafe(32)
    token_hash = hashlib.sha256(token.encode("utf-8")).hexdigest()
    with db_connection() as connection:
        connection.execute(
            """
            INSERT INTO prize_claims
                (token_hash, prize_id, telegram_id, username, chat_id, created_at,
                 proof_duration_seconds)
            VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (
                token_hash,
                prize_id,
                telegram_id,
                username,
                str(chat_id),
                utc_now().isoformat(),
                proof_duration_seconds,
            ),
        )
    return token


def register_claim_click(
    token: str, expected_telegram_id: Optional[str] = None
) -> tuple[str, str, int, int]:
    if not re.fullmatch(r"[A-Za-z0-9_-]{20,100}", token):
        raise HTTPException(status_code=404, detail="Ссылка не найдена.")

    token_hash = hashlib.sha256(token.encode("utf-8")).hexdigest()
    now = utc_now()
    with db_connection() as connection:
        connection.execute("BEGIN IMMEDIATE")
        claim = connection.execute(
            """
            SELECT c.id, c.clicked_at, c.telegram_id, c.proof_duration_seconds,
                   p.id AS prize_id, p.voucher_url, p.expires_at
            FROM prize_claims c
            JOIN prizes p ON p.id = c.prize_id
            WHERE c.token_hash = ?
            """,
            (token_hash,),
        ).fetchone()
        if claim is None:
            raise HTTPException(status_code=404, detail="Ссылка не найдена.")

        if (
            expected_telegram_id is not None
            and claim["telegram_id"] != expected_telegram_id
        ):
            raise HTTPException(
                status_code=403,
                detail="Эта кнопка предназначена для другого победителя.",
            )

        expiration = datetime.fromisoformat(claim["expires_at"])
        if now >= expiration:
            raise HTTPException(status_code=410, detail="Срок получения приза истёк.")

        if claim["clicked_at"] is None:
            connection.execute(
                """
                UPDATE prize_claims
                SET clicked_at = ?, proof_deadline_at = ?, status = 'waiting_video'
                WHERE id = ? AND clicked_at IS NULL
                """,
                (
                    now.isoformat(),
                    (
                        now
                        + timedelta(seconds=claim["proof_duration_seconds"])
                    ).isoformat(),
                    claim["id"],
                ),
            )
        return (
            claim["voucher_url"],
            claim["expires_at"],
            claim["prize_id"],
            claim["proof_duration_seconds"],
        )


def find_claim_waiting_for_video(telegram_id: str):
    with db_connection() as connection:
        return connection.execute(
            """
            SELECT *
            FROM prize_claims
            WHERE telegram_id = ?
              AND status IN ('waiting_video', 'resend_requested')
              AND clicked_at IS NOT NULL
            ORDER BY clicked_at DESC, id DESC
            LIMIT 1
            """,
            (telegram_id,),
        ).fetchone()


def create_proof_submission(
    claim_id: int,
    source_chat_id: int,
    source_message_id: int,
    moderation_chat_id: str,
    is_late: bool,
) -> int:
    with db_connection() as connection:
        cursor = connection.execute(
            """
            INSERT INTO proof_submissions
                (claim_id, source_chat_id, source_message_id, received_at, is_late,
                 moderation_chat_id)
            VALUES (?, ?, ?, ?, ?, ?)
            """,
            (
                claim_id,
                str(source_chat_id),
                source_message_id,
                utc_now().isoformat(),
                int(is_late),
                moderation_chat_id,
            ),
        )
        connection.execute(
            "UPDATE prize_claims SET status = 'review' WHERE id = ?",
            (claim_id,),
        )
        return cursor.lastrowid


def mark_submission_forwarded(
    submission_id: int, moderation_message_id: int
) -> None:
    with db_connection() as connection:
        connection.execute(
            """
            UPDATE proof_submissions
            SET moderation_message_id = ?, status = 'pending'
            WHERE id = ?
            """,
            (moderation_message_id, submission_id),
        )


def set_proof_status(
    submission_id: int,
    claim_id: int,
    submission_status: str,
    claim_status: str,
) -> None:
    with db_connection() as connection:
        connection.execute(
            "UPDATE proof_submissions SET status = ? WHERE id = ?",
            (submission_status, submission_id),
        )
        connection.execute(
            "UPDATE prize_claims SET status = ? WHERE id = ?",
            (claim_status, claim_id),
        )


def get_proof_submission(submission_id: int):
    with db_connection() as connection:
        return connection.execute(
            """
            SELECT s.*, c.telegram_id, c.prize_id
            FROM proof_submissions s
            JOIN prize_claims c ON c.id = s.claim_id
            WHERE s.id = ?
            """,
            (submission_id,),
        ).fetchone()


def get_claim_for_submission(claim_id: int):
    with db_connection() as connection:
        return connection.execute(
            "SELECT * FROM prize_claims WHERE id = ?", (claim_id,)
        ).fetchone()


def moderation_destinations() -> list[str]:
    destinations = [MODERATION_CHAT_ID] if MODERATION_CHAT_ID else []
    destinations.extend(sorted(ADMIN_IDS))
    return list(dict.fromkeys(destinations))


async def notify_moderators(bot, text: str) -> bool:
    from telegram.error import TelegramError

    sent = False
    destinations = moderation_destinations()
    if not destinations:
        logger.error("No moderator or administrator destinations are configured")
        return False
    for chat_id in destinations:
        try:
            await bot.send_message(chat_id=chat_id, text=text)
        except TelegramError:
            logger.exception("Could not notify a moderator destination")
        else:
            sent = True
    return sent


def set_support_active(
    telegram_id: str,
    chat_id: int,
    username: Optional[str],
    active: bool,
) -> None:
    now = utc_now().isoformat()
    with db_connection() as connection:
        connection.execute(
            """
            INSERT INTO support_threads
                (user_id, username, chat_id, active, created_at, updated_at)
            VALUES (?, ?, ?, ?, ?, ?)
            ON CONFLICT(user_id) DO UPDATE SET
                username = excluded.username,
                chat_id = excluded.chat_id,
                active = excluded.active,
                updated_at = excluded.updated_at
            """,
            (
                telegram_id,
                username,
                str(chat_id),
                int(active),
                now,
                now,
            ),
        )


def get_support_thread(telegram_id: str):
    with db_connection() as connection:
        return connection.execute(
            "SELECT * FROM support_threads WHERE user_id = ?",
            (telegram_id,),
        ).fetchone()


def save_support_message(
    user_id: str,
    username: Optional[str],
    source_chat_id: int,
    source_message_id: int,
    admin_chat_id: str,
    admin_message_id: int,
    admin_info_message_id: Optional[int],
) -> None:
    with db_connection() as connection:
        connection.execute(
            """
            INSERT INTO support_messages
                (user_id, username, source_chat_id, source_message_id,
                 admin_chat_id, admin_message_id, admin_info_message_id, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                user_id,
                username,
                str(source_chat_id),
                source_message_id,
                admin_chat_id,
                admin_message_id,
                admin_info_message_id,
                utc_now().isoformat(),
            ),
        )


def find_support_reply(admin_chat_id: str, reply_message_id: int):
    with db_connection() as connection:
        return connection.execute(
            """
            SELECT *
            FROM support_messages
            WHERE admin_chat_id = ?
              AND (admin_message_id = ? OR admin_info_message_id = ?)
            ORDER BY id DESC
            LIMIT 1
            """,
            (admin_chat_id, reply_message_id, reply_message_id),
        ).fetchone()


async def handle_support_command(update, context) -> None:
    telegram_user = update.effective_user

    if update.effective_chat.type != "private":
        await update.effective_message.reply_text(
            "Техподдержка доступна только в личном чате с ботом."
        )
        return

    set_support_active(
        str(telegram_user.id),
        update.effective_chat.id,
        telegram_user.username,
        True,
    )
    await update.effective_message.reply_text(
        "Режим техподдержки включён.\n"
        "Отправляйте сюда текст, фото, видео, документы или другие сообщения — "
        "они попадут администратору. Ответы администратор отправит вам этим же ботом.\n"
        "Чтобы выключить: /supportstop"
    )


async def handle_support_stop_command(update, context) -> None:
    telegram_user = update.effective_user

    if update.effective_chat.type != "private":
        await update.effective_message.reply_text(
            "Техподдержка доступна только в личном чате с ботом."
        )
        return

    set_support_active(
        str(telegram_user.id),
        update.effective_chat.id,
        telegram_user.username,
        False,
    )
    await update.effective_message.reply_text(
        "Режим техподдержки выключен."
    )


async def handle_support_message(update, context) -> None:
    from telegram.error import TelegramError

    message = update.effective_message
    if message is None or update.effective_chat is None:
        return

    telegram_user = update.effective_user
    chat_id = str(update.effective_chat.id)

    if str(telegram_user.id) in ADMIN_IDS:
        reply = message.reply_to_message
        if reply is not None:
            support_message = find_support_reply(chat_id, reply.message_id)
            if support_message is not None:
                try:
                    await context.bot.copy_message(
                        chat_id=int(support_message["user_id"]),
                        from_chat_id=message.chat_id,
                        message_id=message.message_id,
                    )
                except TelegramError:
                    logger.exception(
                        "Could not send admin support reply to user %s",
                        support_message["user_id"],
                    )
                    await message.reply_text(
                        "Не удалось отправить ответ пользователю."
                    )
                else:
                    await message.reply_text("Ответ отправлен пользователю.")
                return
        return

    thread = get_support_thread(str(telegram_user.id))
    if thread is None or not thread["active"]:
        if message.video or (
            message.document
            and (message.document.mime_type or "").startswith("video/")
        ):
            await handle_video(update, context)
        return

    admin_ids = sorted(ADMIN_IDS)
    if not admin_ids:
        await message.reply_text(
            "Техподдержка сейчас недоступна. Сообщите администратору."
        )
        return
    admin_chat_id = admin_ids[0]

    try:
        forwarded = await context.bot.copy_message(
            chat_id=int(admin_chat_id),
            from_chat_id=message.chat_id,
            message_id=message.message_id,
        )
    except TelegramError:
        logger.exception(
            "Could not forward support message from user %s",
            telegram_user.id,
        )
        await message.reply_text(
            "Не удалось передать сообщение техподдержке. Попробуйте ещё раз."
        )
        return

    username = telegram_user.username
    recipient = f"@{username}" if username else "без username"
    try:
        info_message = await context.bot.send_message(
            chat_id=int(admin_chat_id),
            text=(
                f"Техподдержка: {recipient} (ID {telegram_user.id}). "
                f"Ответьте на это сообщение или на сообщение выше."
            ),
            reply_to_message_id=forwarded.message_id,
        )
    except TelegramError:
        logger.exception(
            "Could not send support sender information to admin %s",
            admin_chat_id,
        )
        info_message = None

    save_support_message(
        str(telegram_user.id),
        username,
        message.chat_id,
        message.message_id,
        admin_chat_id,
        forwarded.message_id,
        info_message.message_id if info_message is not None else None,
    )


def mark_prize_delivered(
    prize_id: int, chat_id: int, message_id: int, expires_at: str
) -> None:
    with db_connection() as connection:
        connection.execute(
            """
            UPDATE prizes SET first_delivered_at = ?
            WHERE id = ? AND first_delivered_at IS NULL
            """,
            (utc_now().isoformat(), prize_id),
        )
        connection.execute(
            """
            INSERT INTO prize_deliveries (chat_id, message_id, expires_at)
            VALUES (?, ?, ?)
            """,
            (str(chat_id), message_id, expires_at),
        )


def mark_delivery_expired(delivery_id: int) -> None:
    with db_connection() as connection:
        connection.execute(
            "UPDATE prize_deliveries SET expired_at = ? WHERE id = ?",
            (utc_now().isoformat(), delivery_id),
        )


async def expire_due_deliveries(bot) -> None:
    from telegram import InlineKeyboardMarkup
    from telegram.error import BadRequest, TelegramError

    now = utc_now().isoformat()
    with db_connection() as connection:
        deliveries = connection.execute(
            """
            SELECT id, chat_id, message_id
            FROM prize_deliveries
            WHERE expired_at IS NULL AND expires_at <= ?
            ORDER BY id
            """,
            (now,),
        ).fetchall()

    for delivery in deliveries:
        try:
            await bot.edit_message_text(
                chat_id=int(delivery["chat_id"]),
                message_id=delivery["message_id"],
                text=EXPIRED_MESSAGE_TEXT,
                reply_markup=InlineKeyboardMarkup([]),
            )
        except BadRequest as error:
            logger.warning(
                "Could not edit expired Telegram message %s: %s",
                delivery["id"],
                error,
            )
        except TelegramError:
            logger.exception(
                "Failed to update expired Telegram message %s; it will be retried",
                delivery["id"],
            )
            continue
        mark_delivery_expired(delivery["id"])


async def expiry_worker(bot) -> None:
    while True:
        await expire_due_deliveries(bot)
        await notify_missing_proof(bot)
        await asyncio.sleep(MESSAGE_EXPIRY_POLL_SECONDS)


async def handle_start(update, context) -> None:
    from telegram import InlineKeyboardButton, InlineKeyboardMarkup

    if update.effective_chat.type != "private":
        await update.effective_message.reply_text(
            "Откройте личный чат с ботом и отправьте /start, чтобы получить приз."
        )
        return

    telegram_user = update.effective_user
    username = telegram_user.username
    prizes = user_prizes(
        {
            "id": str(telegram_user.id),
            "username": username.lower() if username else None,
        }
    )
    available = [prize for prize in prizes if prize["status"] == "available"]
    expired_count = len(prizes) - len(available)

    if not available:
        if expired_count:
            await update.effective_message.reply_text(
                "Срок получения вашего приза истёк."
            )
        else:
            await update.effective_message.reply_text(
                "Для вашего аккаунта пока не найдено призов. "
                "Если вы победитель, попросите организатора проверить ваш Telegram ID или тег."
            )
        return

    for prize in available:
        expiration = datetime.fromisoformat(prize["expires_at"]).astimezone(
            timezone.utc
        )
        claim_token = create_claim_link(
            prize["id"],
            str(telegram_user.id),
            username.lower() if username else None,
            update.effective_chat.id,
            prize["proof_duration_seconds"],
        )
        keyboard = InlineKeyboardMarkup(
            [
                [
                    InlineKeyboardButton(
                        "Получить приз",
                        callback_data=f"claim:{claim_token}:get",
                    )
                ]
            ]
        )
        sent_message = await update.effective_message.reply_text(
            "Поздравляем! Ваш приз доступен до "
            f"{expiration.strftime('%d.%m.%Y %H:%M UTC')}.\n"
            "Нажмите «Получить приз»: бот отправит ссылку и инструкции "
            "по видео-доказательству.",
            reply_markup=keyboard,
        )
        mark_prize_delivered(
            prize["id"],
            update.effective_chat.id,
            sent_message.message_id,
            prize["expires_at"],
        )

    if expired_count:
        await update.effective_message.reply_text(
            "Срок получения ещё одного вашего приза уже истёк."
        )


async def handle_claim_callback(update, context, claim_token: str) -> None:
    from telegram import InlineKeyboardMarkup
    from telegram.error import TelegramError

    query = update.callback_query
    if query.message is None or query.message.chat.type != "private":
        await query.answer(
            "Откройте личный чат с ботом, чтобы получить ссылку.", show_alert=True
        )
        return

    try:
        voucher_url, expires_at, prize_id, proof_duration_seconds = (
            register_claim_click(claim_token, str(query.from_user.id))
        )
    except HTTPException as error:
        await query.answer(error.detail, show_alert=True)
        return

    await query.answer()
    try:
        link_message = await context.bot.send_message(
            chat_id=query.message.chat.id,
            text=(
                f"Ссылка на ваш приз:\n{voucher_url}\n\n"
                "От вас также потребуется видео-доказательство того, как вы "
                "получаете приз. Отправьте видео сюда, в чат с ботом, — "
                "модерация его проверит.\n"
                "Видео нужно прислать в течение "
                f"{format_proof_duration(proof_duration_seconds)} с момента нажатия. "
                "Если оно не поступит, администратор получит уведомление."
            ),
            disable_web_page_preview=True,
        )
    except TelegramError:
        logger.exception("Could not send prize link after claim callback")
        return

    mark_prize_delivered(
        prize_id,
        query.message.chat.id,
        link_message.message_id,
        expires_at,
    )
    try:
        await query.edit_message_text(
            "Приз получен. Ссылка и инструкции отправлены следующим сообщением.",
            reply_markup=InlineKeyboardMarkup([]),
        )
    except TelegramError:
        logger.exception("Could not remove the used claim button")


async def handle_video(update, context) -> None:
    from telegram import InlineKeyboardButton, InlineKeyboardMarkup
    from telegram.error import TelegramError

    telegram_user = update.effective_user
    message = update.effective_message
    if update.effective_chat.type != "private":
        await message.reply_text(
            "Отправьте видео в личный чат с ботом, чтобы оно не появилось в группе."
        )
        return

    claim = find_claim_waiting_for_video(str(telegram_user.id))
    if claim is None:
        await message.reply_text(
            "Сначала нажмите кнопку получения приза, чтобы начать отсчёт времени "
            "и отправить видео-доказательство."
        )
        return

    moderator_chat_id = MODERATION_CHAT_ID or next(iter(sorted(ADMIN_IDS)), "")
    if not moderator_chat_id:
        logger.error("No moderator or administrator chat is configured")
        await message.reply_text(
            "Не удалось передать видео на проверку. Сообщите администратору."
        )
        return

    deadline = datetime.fromisoformat(claim["proof_deadline_at"])
    is_late = utc_now() > deadline
    previous_status = claim["status"]
    submission_id = create_proof_submission(
        claim["id"],
        message.chat_id,
        message.message_id,
        moderator_chat_id,
        is_late,
    )
    username = telegram_user.username
    recipient = f"@{escape(username)}" if username else "без username"
    late_text = "\nВидео получено позже установленного часа." if is_late else ""
    caption = (
        f"Видео-доказательство от {recipient} (ID {telegram_user.id}), "
        f"приз #{claim['prize_id']}.\n"
        f"@{ADMIN_USERNAME}{late_text}"
    )
    keyboard = InlineKeyboardMarkup(
        [
            [
                InlineKeyboardButton(
                    "Опубликовать", callback_data=f"proof:{submission_id}:publish"
                )
            ],
            [
                InlineKeyboardButton(
                    "Попросить переслать",
                    callback_data=f"proof:{submission_id}:resend",
                ),
                InlineKeyboardButton(
                    "Игнорировать", callback_data=f"proof:{submission_id}:ignore"
                ),
            ],
        ]
    )
    try:
        moderator_message = await context.bot.copy_message(
            chat_id=moderator_chat_id,
            from_chat_id=message.chat_id,
            message_id=message.message_id,
            caption=caption,
            reply_markup=keyboard,
        )
    except TelegramError:
        set_proof_status(
            submission_id,
            claim["id"],
            "delivery_failed",
            previous_status,
        )
        logger.exception("Could not forward proof submission %s", submission_id)
        await message.reply_text(
            "Не удалось передать видео администратору. Попробуйте отправить его ещё раз."
        )
        return

    mark_submission_forwarded(submission_id, moderator_message.message_id)
    await message.reply_text(
        "Видео отправлено администратору на проверку."
        + (" Администратор увидит, что срок был превышен." if is_late else "")
    )


async def handle_proof_callback(update, context, submission_id: int, action: str) -> None:
    from telegram import InlineKeyboardButton, InlineKeyboardMarkup
    from telegram.error import TelegramError

    query = update.callback_query
    if str(query.from_user.id) not in ADMIN_IDS:
        await query.answer("Это действие доступно только администратору.", show_alert=True)
        return

    submission = get_proof_submission(submission_id)
    if submission is None or submission["status"] != "pending":
        await query.answer("Это видео уже обработано.", show_alert=True)
        return
    claim = get_claim_for_submission(submission["claim_id"])
    if claim is None:
        await query.answer("Не удалось найти заявку.", show_alert=True)
        return

    if action == "ignore":
        set_proof_status(submission_id, claim["id"], "ignored", "ignored")
        await query.edit_message_reply_markup(
            reply_markup=InlineKeyboardMarkup([])
        )
        await query.answer("Видео проигнорировано.")
        return

    if action == "resend":
        now = utc_now()
        with db_connection() as connection:
            connection.execute(
                """
                UPDATE prize_claims
                SET status = 'resend_requested', proof_deadline_at = ?,
                    timeout_notified_at = NULL
                WHERE id = ?
                """,
                (
                    (
                        now
                        + timedelta(seconds=claim["proof_duration_seconds"])
                    ).isoformat(),
                    claim["id"],
                ),
            )
            connection.execute(
                "UPDATE proof_submissions SET status = 'resend_requested' WHERE id = ?",
                (submission_id,),
            )
        try:
            await context.bot.send_message(
                chat_id=claim["telegram_id"],
                text=(
                    "Администратор попросил отправить новое видео-доказательство. "
                    "Пожалуйста, пришлите видео в течение "
                    f"{format_proof_duration(claim['proof_duration_seconds'])}."
                ),
            )
        except TelegramError:
            set_proof_status(submission_id, claim["id"], "pending", "review")
            logger.exception(
                "Could not request a new proof video for submission %s",
                submission_id,
            )
            await query.answer(
                "Не удалось написать победителю. Проверьте личный чат бота.",
                show_alert=True,
            )
            return
        await query.edit_message_reply_markup(
            reply_markup=InlineKeyboardMarkup([])
        )
        await query.answer("Победителю отправлен запрос нового видео.")
        return

    if action == "publish":
        if not REVIEW_CHANNEL_ID:
            await query.answer(
                "Сначала настройте REVIEW_CHANNEL_ID и добавьте бота администратором канала.",
                show_alert=True,
            )
            return
        consent_keyboard = InlineKeyboardMarkup(
            [
                [
                    InlineKeyboardButton(
                        "Разрешаю публикацию",
                        callback_data=f"consent:{submission_id}:yes",
                    ),
                    InlineKeyboardButton(
                        "Не разрешаю",
                        callback_data=f"consent:{submission_id}:no",
                    ),
                ]
            ]
        )
        set_proof_status(
            submission_id, claim["id"], "awaiting_consent", "awaiting_consent"
        )
        try:
            await context.bot.send_message(
                chat_id=claim["telegram_id"],
                text=(
                    "Администратор хочет опубликовать ваше видео в канале. "
                    "Разрешаете публикацию?"
                ),
                reply_markup=consent_keyboard,
            )
        except TelegramError:
            set_proof_status(submission_id, claim["id"], "pending", "review")
            logger.exception(
                "Could not request publication consent for submission %s",
                submission_id,
            )
            await query.answer(
                "Не удалось запросить согласие у победителя.",
                show_alert=True,
            )
            return
        await query.edit_message_reply_markup(
            reply_markup=InlineKeyboardMarkup([])
        )
        await query.answer("Запрос согласия отправлен победителю.")
        return

    await query.answer("Неизвестное действие.", show_alert=True)


async def handle_consent_callback(update, context, submission_id: int, decision: str) -> None:
    from telegram.error import TelegramError

    query = update.callback_query
    submission = get_proof_submission(submission_id)
    if submission is None or submission["status"] != "awaiting_consent":
        await query.answer("Этот запрос уже обработан.", show_alert=True)
        return
    if str(query.from_user.id) != submission["telegram_id"]:
        await query.answer(
            "Только победитель может ответить на этот запрос.", show_alert=True
        )
        return

    claim = get_claim_for_submission(submission["claim_id"])
    if claim is None:
        await query.answer("Не удалось найти заявку.", show_alert=True)
        return

    if decision == "no":
        set_proof_status(
            submission_id, claim["id"], "consent_denied", "consent_denied"
        )
        await query.edit_message_text("Публиковать видео не будем.")
        await notify_moderators(
            context.bot,
            f"@{ADMIN_USERNAME}: победитель ID {claim['telegram_id']} "
            "не дал согласие на публикацию видео.",
        )
        await query.answer("Ваш выбор сохранён.")
        return

    if decision != "yes":
        await query.answer("Неизвестный ответ.", show_alert=True)
        return

    if not REVIEW_CHANNEL_ID:
        await query.answer("Канал для отзывов не настроен.", show_alert=True)
        return
    recipient = (
        f"@{claim['username']}" if claim["username"] else "без username"
    )
    caption = f"Видео-пруф от {recipient} (ID {claim['telegram_id']})"
    try:
        await context.bot.copy_message(
            chat_id=REVIEW_CHANNEL_ID,
            from_chat_id=submission["source_chat_id"],
            message_id=submission["source_message_id"],
            caption=caption,
        )
    except TelegramError:
        logger.exception(
            "Could not publish consented proof submission %s", submission_id
        )
        await query.answer(
            "Не удалось опубликовать видео. Попробуйте позже.", show_alert=True
        )
        return

    set_proof_status(submission_id, claim["id"], "published", "published")
    await query.edit_message_text("Спасибо! Видео опубликовано в канале.")
    await notify_moderators(
        context.bot,
        f"@{ADMIN_USERNAME}: {caption} опубликовано.",
    )
    await query.answer("Видео опубликовано.")


async def handle_callback(update, context) -> None:
    query = update.callback_query
    if query is None or not query.data:
        return
    parts = query.data.split(":")
    if len(parts) != 3:
        await query.answer("Неизвестное действие.", show_alert=True)
        return
    action_type, raw_id, action = parts
    logger.info("Received Telegram callback action: %s", action_type)
    if action_type == "claim":
        if action != "get":
            await query.answer("Неизвестное действие.", show_alert=True)
            return
        await handle_claim_callback(update, context, raw_id)
        return

    try:
        record_id = int(raw_id)
    except ValueError:
        await query.answer("Некорректный запрос.", show_alert=True)
        return

    if action_type == "proof":
        await handle_proof_callback(update, context, record_id, action)
    elif action_type == "consent":
        await handle_consent_callback(update, context, record_id, action)
    else:
        await query.answer("Неизвестное действие.", show_alert=True)


async def notify_missing_proof(bot) -> None:
    now = utc_now().isoformat()
    with db_connection() as connection:
        claims = connection.execute(
            """
            SELECT id, telegram_id, username, prize_id, proof_duration_seconds
            FROM prize_claims
            WHERE status IN ('waiting_video', 'resend_requested')
              AND proof_deadline_at <= ?
              AND timeout_notified_at IS NULL
            ORDER BY proof_deadline_at
            """,
            (now,),
        ).fetchall()

    for claim in claims:
        winner = (
            f"@{claim['username']}"
            if claim["username"]
            else f"ID {claim['telegram_id']}"
        )
        text = (
            f"@{ADMIN_USERNAME}, победитель {winner} нажал кнопку получения приза "
            f"#{claim['prize_id']}, но не прислал видео в течение "
            f"{format_proof_duration(claim['proof_duration_seconds'])}."
        )
        if await notify_moderators(bot, text):
            with db_connection() as connection:
                connection.execute(
                    "UPDATE prize_claims SET timeout_notified_at = ? WHERE id = ?",
                    (utc_now().isoformat(), claim["id"]),
                )


async def handle_admin(update, context) -> None:
    from telegram import InlineKeyboardButton, InlineKeyboardMarkup, WebAppInfo

    if str(update.effective_user.id) not in ADMIN_IDS:
        await update.effective_message.reply_text(
            "Эта команда доступна только администратору."
        )
        return
    await update.effective_message.reply_text(
        "Откройте админ-панель. Для входа потребуется пароль.",
        reply_markup=InlineKeyboardMarkup(
            [
                [
                    InlineKeyboardButton(
                        "Открыть админ-панель", web_app=WebAppInfo(WEBAPP_URL)
                    )
                ]
            ]
        ),
    )


def require_admin(init_data: str, password: str) -> dict:
    user = validate_init_data(init_data)
    if user["id"] not in ADMIN_IDS:
        raise HTTPException(status_code=403, detail="Administrator access required")
    if not ADMIN_PASSWORD_HASH or not verify_admin_password(
        password, ADMIN_PASSWORD_HASH
    ):
        raise HTTPException(status_code=401, detail="Incorrect administrator password")
    return user


@asynccontextmanager
async def lifespan(_: FastAPI):
    init_db()
    bot_application = None
    expiry_task = None
    if BOT_TOKEN:
        if not WEBAPP_URL.startswith("https://"):
            raise RuntimeError(
                "WEBAPP_URL must be an HTTPS URL for the administrator panel"
            )
        from telegram import Update
        from telegram.ext import (
            Application,
            CallbackQueryHandler,
            CommandHandler,
            MessageHandler,
            filters,
        )

        bot_application = Application.builder().token(BOT_TOKEN).build()

        async def log_telegram_error(_, context):
            if context.error is not None:
                logger.error(
                    "Unhandled Telegram update error",
                    exc_info=(
                        type(context.error),
                        context.error,
                        context.error.__traceback__,
                    ),
                )

        async def show_id(update, context):
            await update.effective_message.reply_text(
                f"Ваш Telegram ID: {update.effective_user.id}"
            )

        bot_application.add_handler(CommandHandler("start", handle_start))
        bot_application.add_handler(CommandHandler("admin", handle_admin))
        bot_application.add_handler(CommandHandler("id", show_id))
        bot_application.add_handler(CommandHandler("support", handle_support_command))
        bot_application.add_handler(
            CommandHandler("supportstop", handle_support_stop_command)
        )
        bot_application.add_handler(MessageHandler(filters.ALL, handle_support_message))
        bot_application.add_handler(CallbackQueryHandler(handle_callback))
        bot_application.add_error_handler(log_telegram_error)
        await bot_application.initialize()
        await bot_application.start()
        await bot_application.updater.start_polling(
            allowed_updates=Update.ALL_TYPES
        )
        expiry_task = asyncio.create_task(expiry_worker(bot_application.bot))
    try:
        yield
    finally:
        if bot_application:
            if expiry_task:
                expiry_task.cancel()
                try:
                    await expiry_task
                except asyncio.CancelledError:
                    pass
            await bot_application.updater.stop()
            await bot_application.stop()
            await bot_application.shutdown()


app = FastAPI(title="Telegram Prize Bot", lifespan=lifespan)
app.mount("/static", StaticFiles(directory=ROOT / "static"), name="static")


@app.api_route("/health", methods=["GET", "HEAD"], response_class=PlainTextResponse)
def health():
    return PlainTextResponse("ok")


@app.middleware("http")
async def disable_admin_panel_cache(request: Request, call_next):
    response = await call_next(request)
    if request.url.path == "/" or request.url.path.startswith("/static/"):
        response.headers["Cache-Control"] = "no-store, no-cache, must-revalidate, max-age=0"
        response.headers["Pragma"] = "no-cache"
        response.headers["Expires"] = "0"
    return response


@app.get("/")
def index():
    return FileResponse(ROOT / "static" / "index.html")


@app.get("/claim/{token}")
def claim_redirect(token: str):
    voucher_url, _, _, _ = register_claim_click(token)
    return RedirectResponse(voucher_url, status_code=302)


def admin_context(
    request: Request,
    x_admin_password: Optional[str] = Header(default=None),
) -> dict:
    return require_admin(
        request.headers.get("X-Telegram-Init-Data", ""), x_admin_password or ""
    )


@app.get("/api/admin/prizes")
def list_admin_prizes(
    request: Request, x_admin_password: Optional[str] = Header(default=None)
):
    admin_context(request, x_admin_password)
    with db_connection() as connection:
        rows = connection.execute("SELECT * FROM prizes ORDER BY id DESC").fetchall()
    return {"prizes": [dict(row) for row in rows]}


@app.post("/api/admin/prizes", status_code=201)
def create_prize(
    prize: PrizeInput,
    request: Request,
    x_admin_password: Optional[str] = Header(default=None),
):
    admin_context(request, x_admin_password)
    expiration = parse_expiration(prize.expires_at)
    proof_duration_seconds = parse_proof_duration(prize.proof_duration)
    url = prize.voucher_url.strip()
    if not re.match(r"^https?://", url, re.IGNORECASE):
        raise HTTPException(status_code=422, detail="Voucher must be an HTTP(S) URL")

    telegram_id = None
    username = None
    if prize.identifier_type == "id":
        identifier = prize.identifier.strip()
        if not identifier.isdigit() or int(identifier) <= 0:
            raise HTTPException(status_code=422, detail="Telegram ID must be a positive number")
        telegram_id = str(int(identifier))
    elif prize.identifier_type == "username":
        username = prize.identifier.strip().removeprefix("@").lower()
        if not re.fullmatch(r"[a-z0-9_]{5,32}", username):
            raise HTTPException(status_code=422, detail="Invalid Telegram username")
    else:
        raise HTTPException(status_code=422, detail="Choose ID or username")

    with db_connection() as connection:
        cursor = connection.execute(
            """
            INSERT INTO prizes
                (telegram_id, username, voucher_url, expires_at, created_at,
                 proof_duration_seconds)
            VALUES (?, ?, ?, ?, ?, ?)
            """,
            (
                telegram_id,
                username,
                url,
                expiration.isoformat(),
                utc_now().isoformat(),
                proof_duration_seconds,
            ),
        )
    return {"id": cursor.lastrowid}


@app.delete("/api/admin/prizes/{prize_id}", status_code=204)
def delete_prize(
    prize_id: int,
    request: Request,
    x_admin_password: Optional[str] = Header(default=None),
):
    admin_context(request, x_admin_password)
    with db_connection() as connection:
        cursor = connection.execute("DELETE FROM prizes WHERE id = ?", (prize_id,))
    if cursor.rowcount == 0:
        raise HTTPException(status_code=404, detail="Prize not found")


if __name__ == "__main__":
    if len(sys.argv) == 2 and sys.argv[1] == "hash-password":
        import getpass

        password = getpass.getpass("New admin password: ")
        if len(password) < 12:
            raise SystemExit("Use a password with at least 12 characters.")
        print(hash_admin_password(password))
    else:
        import uvicorn

        uvicorn.run(
            "app:app",
            host="0.0.0.0",
            port=int(os.getenv("PORT", "8000")),
            access_log=False,
        )
