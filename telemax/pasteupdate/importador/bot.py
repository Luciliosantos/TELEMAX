import json
import os
import re
import secrets
import sqlite3
from pathlib import Path

from telegram import Update, InlineKeyboardButton, InlineKeyboardMarkup, WebAppInfo
from telegram.ext import (
    Application, CommandHandler, MessageHandler,
    CallbackQueryHandler, ContextTypes, filters
)

BASE = Path(__file__).resolve().parent
DB = BASE / "data" / "links.db"
PUBLIC_URL = "https://paste.lsnet.shop"
TOKEN = os.environ.get("TELEGRAM_BOT_TOKEN", "")
MAX_JSON_SIZE = 256 * 1024


def connect():
    con = sqlite3.connect(DB)
    con.execute("""
        CREATE TABLE IF NOT EXISTS links (
            id TEXT PRIMARY KEY,
            content TEXT NOT NULL,
            updated_at TEXT DEFAULT CURRENT_TIMESTAMP
        )
    """)
    columns = [r[1] for r in con.execute("PRAGMA table_info(links)")]
    if "user_id" not in columns:
        con.execute("ALTER TABLE links ADD COLUMN user_id TEXT")
    con.commit()
    return con


def green_button(text, callback_data):
    return InlineKeyboardButton(
        text,
        callback_data=callback_data,
        api_kwargs={"style": "success"}
    )


def menu():
    return InlineKeyboardMarkup([
        [green_button("📄 Publicar JSON", "json")],
        [green_button("📦 Enviar APK (desativado)", "apk")],
        [green_button("🔄 Atualizar JSON", "updates")],
        [green_button("📁 Meus arquivos e links", "files")],
        [green_button("ℹ️ Ajuda e informações", "help")],
    ])


def back_button():
    return InlineKeyboardMarkup([
        [green_button("⬅️ Menu principal", "home")]
    ])


def home_text():
    return (
        "🚀 JSON LINK BOT\n"
        "━━━━━━━━━━━━━━━━━━\n\n"
        "👋 Sua central de configurações JSON.\n\n"
        "📄 Publique um novo JSON\n"
        "✏️ Edite arquivos existentes\n"
        "🔗 Preserve o link permanente\n"
        "🔢 Incremente a versão automaticamente\n\n"
        "📦 Hospedagem de APK: desativada\n\n"
        "👇 Escolha uma opção:"
    )


def increment_version(version):
    """Incrementa MAJOR.MINOR.PATCH com virada a cada 9."""
    match = re.fullmatch(r"\s*(\d+)\.(\d+)\.(\d+)\s*", str(version or ""))
    if not match:
        return "1.0.1"

    major, minor, patch = map(int, match.groups())

    if patch < 9:
        patch += 1
    else:
        patch = 0
        if minor < 9:
            minor += 1
        else:
            minor = 0
            major += 1

    return f"{major}.{minor}.{patch}"


async def start(update: Update, context: ContextTypes.DEFAULT_TYPE):
    context.user_data.pop("waiting_for", None)
    await update.effective_message.reply_text(
        home_text(), reply_markup=menu()
    )


async def show_home(query, context):
    context.user_data.pop("waiting_for", None)
    await query.edit_message_text(
        home_text(), reply_markup=menu()
    )


async def button_handler(update: Update, context: ContextTypes.DEFAULT_TYPE):
    query = update.callback_query
    await query.answer()
    choice = query.data
    user_id = str(update.effective_user.id)

    if choice == "home":
        await show_home(query, context)

    elif choice == "json":
        context.user_data["waiting_for"] = "new_json"
        await query.edit_message_text(
            "📄 PUBLICAR NOVO JSON\n"
            "━━━━━━━━━━━━━━━━━━\n\n"
            "Envie o arquivo .json como documento.\n\n"
            "O bot vai gerar um link permanente e preencher "
            "automaticamente o campo UrlUpdate com esse endereço.\n\n"
            "Depois você poderá editar o JSON sem mudar o link.",
            reply_markup=back_button()
        )

    elif choice == "apk":
        context.user_data.pop("waiting_for", None)
        await query.edit_message_text(
            "📦 ENVIO DE APK\n"
            "━━━━━━━━━━━━━━━━━━\n\n"
            "⛔ RECURSO DESATIVADO\n\n"
            "A hospedagem de APKs está temporariamente desativada.\n\n"
            "📄 A edição de JSON continua disponível.",
            reply_markup=InlineKeyboardMarkup([
                [green_button("⬅️ Menu principal", "home")]
            ])
        )

    elif choice in ("updates", "files"):
        with connect() as con:
            rows = con.execute(
                "SELECT id, content, updated_at FROM links "
                "WHERE user_id=? ORDER BY updated_at DESC LIMIT 20",
                (user_id,)
            ).fetchall()

        if not rows:
            await query.edit_message_text(
                "📁 MEUS JSONS\n"
                "━━━━━━━━━━━━━━━━━━\n\n"
                "📭 Você ainda não tem JSONs publicados por esta versão do bot.\n\n"
                "Use Publicar JSON no menu principal para criar o primeiro.",
                reply_markup=InlineKeyboardMarkup([
                    [green_button("⬅️ Menu principal", "home")]
                ])
            )
            return

        buttons = []
        for link_id, content, updated_at in rows:
            try:
                data = json.loads(content)
                version = data.get("Version", "sem versão")
            except (ValueError, AttributeError):
                version = "?"
            label = f"✏️ {version} — {link_id[:12]}"
            buttons.append([
                green_button(label[:60], "edit:" + link_id)
            ])

        buttons.append([green_button("⬅️ Menu principal", "home")])

        await query.edit_message_text(
            "📁 SEUS JSONS\n"
            "━━━━━━━━━━━━━━━━━━\n\n"
            "Selecione um JSON para ver, editar ou atualizar.\n"
            "O endereço permanente será preservado.",
            reply_markup=InlineKeyboardMarkup(buttons)
        )

    elif choice.startswith("edit:"):
        link_id = choice[5:]
        with connect() as con:
            row = con.execute(
                "SELECT content FROM links WHERE id=? AND user_id=?",
                (link_id, user_id)
            ).fetchone()

        if not row:
            await query.edit_message_text(
                "❌ JSON não encontrado na sua lista.",
                reply_markup=back_button()
            )
            return

        try:
            data = json.loads(row[0])
        except ValueError:
            await query.edit_message_text(
                "❌ O conteúdo salvo não é um JSON válido.",
                reply_markup=back_button()
            )
            return

        permanent_url = f"{PUBLIC_URL}/raw/{link_id}"
        data["UrlUpdate"] = permanent_url
        context.user_data["waiting_for"] = "edit_json:" + link_id
        await query.edit_message_text(
            "📝 EDITAR JSON PELO MINI APP\n\n"
            "Edite e salve diretamente no editor. "
            "Não precisa baixar nem reenviar arquivos.",
            reply_markup=InlineKeyboardMarkup([
                [InlineKeyboardButton(
                    "🔴 ✏️ Abrir editor visual",
                    web_app=WebAppInfo(url=f"{PUBLIC_URL}/editor?link_id={link_id}")
                )],
                [green_button("❌ Cancelar edição", "files")],
                [green_button("⬅️ Menu principal", "home")]
            ])
        )

    elif choice == "help":
        await query.edit_message_text(
            "ℹ️ COMO USAR\n"
            "━━━━━━━━━━━━━━━━━━\n\n"
            "1. Publique um JSON.\n"
            "2. Abra Atualizar JSON.\n"
            "3. Selecione o JSON desejado.\n"
            "4. Envie o conteúdo editado.\n"
            "5. O bot incrementa a versão e preserva o link.\n\n"
            "O campo UrlUpdate aponta para o link permanente do JSON.",
            reply_markup=back_button()
        )


async def save_json(update, context, data, existing_id=None):
    user_id = str(update.effective_user.id)

    if not isinstance(data, dict):
        await update.effective_message.reply_text(
            "❌ O JSON precisa ser um objeto com chaves e valores.",
            reply_markup=back_button()
        )
        return

    if existing_id:
        with connect() as con:
            row = con.execute(
                "SELECT content FROM links WHERE id=? AND user_id=?",
                (existing_id, user_id)
            ).fetchone()

        if not row:
            context.user_data.pop("waiting_for", None)
            await update.effective_message.reply_text(
                "❌ JSON não encontrado ou sem permissão.",
                reply_markup=back_button()
            )
            return

        try:
            old_data = json.loads(row[0])
        except ValueError:
            old_data = {}

        old_version = old_data.get("Version", "1.0.0")
        data["Version"] = increment_version(old_version)
        link_id = existing_id
    else:
        link_id = secrets.token_urlsafe(9)
        data.setdefault("Version", "1.0.0")

    permanent_url = f"{PUBLIC_URL}/raw/{link_id}"
    data["UrlUpdate"] = permanent_url
    raw = json.dumps(data, ensure_ascii=False, separators=(",", ":"))

    with connect() as con:
        if existing_id:
            cur = con.execute(
                "UPDATE links SET content=?, updated_at=CURRENT_TIMESTAMP "
                "WHERE id=? AND user_id=?",
                (raw, link_id, user_id)
            )
            if cur.rowcount == 0:
                await update.effective_message.reply_text(
                    "❌ Não foi possível atualizar este JSON.",
                    reply_markup=back_button()
                )
                return
        else:
            con.execute(
                "INSERT INTO links(id, content, user_id) VALUES (?, ?, ?)",
                (link_id, raw, user_id)
            )

    context.user_data.pop("waiting_for", None)
    await update.effective_message.reply_text(
        "✅ JSON SALVO COM SUCESSO!\n"
        "━━━━━━━━━━━━━━━━━━\n\n"
        f"🔢 Versão: {data['Version']}\n"
        f"🔗 Link permanente:\n{permanent_url}\n\n"
        "As próximas edições deste JSON manterão o mesmo link.",
        reply_markup=InlineKeyboardMarkup([
            [green_button("✏️ Atualizar JSON", "updates")],
            [green_button("🏠 Menu principal", "home")]
        ])
    )


async def receive_document(update: Update, context: ContextTypes.DEFAULT_TYPE):
    doc = update.effective_message.document
    if not doc or not doc.file_name:
        return

    waiting = context.user_data.get("waiting_for")
    if waiting != "new_json" and not (
        isinstance(waiting, str) and waiting.startswith("edit_json:")
    ):
        await update.effective_message.reply_text(
            "Abra o menu e escolha Publicar JSON ou Atualizar JSON."
        )
        return

    if not doc.file_name.lower().endswith(".json"):
        await update.effective_message.reply_text("Envie somente arquivos .json.")
        return

    if doc.file_size and doc.file_size > MAX_JSON_SIZE:
        await update.effective_message.reply_text("Limite do JSON: 256 KB.")
        return

    temp = BASE / ("temp_" + secrets.token_hex(8) + ".json")
    try:
        tg_file = await doc.get_file()
        await tg_file.download_to_drive(custom_path=str(temp))
        try:
            data = json.loads(temp.read_text(encoding="utf-8-sig"))
        except (ValueError, UnicodeDecodeError):
            await update.effective_message.reply_text("❌ JSON inválido.")
            return

        existing_id = None
        if isinstance(waiting, str) and waiting.startswith("edit_json:"):
            existing_id = waiting.split(":", 1)[1]

        await save_json(update, context, data, existing_id)
    finally:
        temp.unlink(missing_ok=True)


async def receive_text(update: Update, context: ContextTypes.DEFAULT_TYPE):
    waiting = context.user_data.get("waiting_for")
    if not waiting or not update.effective_message.text:
        return

    text = update.effective_message.text.strip()
    if len(text.encode("utf-8")) > MAX_JSON_SIZE:
        await update.effective_message.reply_text("JSON muito grande. Limite: 256 KB.")
        return

    try:
        data = json.loads(text)
    except ValueError:
        await update.effective_message.reply_text(
            "❌ Não consegui interpretar o JSON.\n"
            "Envie o objeto JSON completo, incluindo { e }."
        )
        return

    existing_id = None
    if isinstance(waiting, str) and waiting.startswith("edit_json:"):
        existing_id = waiting.split(":", 1)[1]

    await save_json(update, context, data, existing_id)


async def unknown(update: Update, context: ContextTypes.DEFAULT_TYPE):
    if update.effective_message:
        await update.effective_message.reply_text(
            "Use /start para abrir o menu do JSON LINK BOT."
        )


def main():
    if not TOKEN:
        raise RuntimeError("TELEGRAM_BOT_TOKEN não configurado.")
    connect().close()
    app = Application.builder().token(TOKEN).build()
    app.add_handler(CommandHandler("start", start))
    app.add_handler(CallbackQueryHandler(button_handler))
    app.add_handler(MessageHandler(filters.Document.ALL, receive_document))
    app.add_handler(MessageHandler(filters.TEXT & ~filters.COMMAND, receive_text))
    app.add_handler(MessageHandler(filters.ALL, unknown))
    print("JSON LINK BOT iniciado.", flush=True)
    app.run_polling()


if __name__ == "__main__":
    main()
