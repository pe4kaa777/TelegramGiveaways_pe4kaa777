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
from pathlib import Path
from typing import Optional
from urllib.parse import parse_qsl

from fastapi import FastAPI, Header, HTTPException, Request
from fastapi.responses import FileResponse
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
WEBAPP_URL = os.getenv("WEBAPP_URL", "")
ADMIN_IDS = {
    item.strip() for item in os.getenv("ADMIN_IDS", "").split(",") if item.strip()
}
ADMIN_PASSWORD_HASH = os.getenv("ADMIN_PASSWORD_HASH", "")
INIT_DATA_MAX_AGE_SECONDS = 24 * 60 * 60
MESSAGE_EXPIRY_POLL_SECONDS = 5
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
                created_at TEXT NOT NULL,
                first_delivered_at TEXT
            )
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


class PrizeInput(BaseModel):
    identifier_type: str
    identifier: str = Field(min_length=1, max_length=100)
    voucher_url: str = Field(min_length=8, max_length=2048)
    expires_at: str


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
                }
            )
        return result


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
        await asyncio.sleep(MESSAGE_EXPIRY_POLL_SECONDS)


async def handle_start(update, context) -> None:
    from telegram import InlineKeyboardButton, InlineKeyboardMarkup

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
        keyboard = InlineKeyboardMarkup(
            [
                [
                    InlineKeyboardButton(
                        "Забрать приз", url=prize["voucher_url"]
                    )
                ]
            ]
        )
        sent_message = await update.effective_message.reply_text(
            "Поздравляем! Ваш приз доступен до "
            f"{expiration.strftime('%d.%m.%Y %H:%M UTC')}.",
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
        from telegram.ext import Application, CommandHandler

        bot_application = Application.builder().token(BOT_TOKEN).build()

        async def show_id(update, context):
            await update.effective_message.reply_text(
                f"Ваш Telegram ID: {update.effective_user.id}"
            )

        bot_application.add_handler(CommandHandler("start", handle_start))
        bot_application.add_handler(CommandHandler("admin", handle_admin))
        bot_application.add_handler(CommandHandler("id", show_id))
        await bot_application.initialize()
        await bot_application.start()
        await bot_application.updater.start_polling()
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


@app.get("/")
def index():
    return FileResponse(ROOT / "static" / "index.html")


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
            INSERT INTO prizes (telegram_id, username, voucher_url, expires_at, created_at)
            VALUES (?, ?, ?, ?, ?)
            """,
            (
                telegram_id,
                username,
                url,
                expiration.isoformat(),
                utc_now().isoformat(),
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

        uvicorn.run("app:app", host="0.0.0.0", port=int(os.getenv("PORT", "8000")))
