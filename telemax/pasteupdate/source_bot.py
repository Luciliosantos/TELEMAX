from importador.analisador import parse_file, compare_fields, apply_selected_fields
from importador.fluxo import comparar, aplicar, validar_json
import json
import os
import re
import secrets
import sqlite3
from pathlib import Path
from vpn_analysis import analyze_document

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
        [green_button("📥 Importar configuração (desativado)", "import_disabled")],
        [green_button("📦 Enviar APK (desativado)", "apk")],
        [green_button("🔄 Atualizar JSON", "updates")],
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


async def analyze_command(update: Update, context: ContextTypes.DEFAULT_TYPE):
    context.user_data["waiting_for"] = "vpn_analysis"
    await update.effective_message.reply_text(
        "🔎 ANÁLISE VPN: envie um arquivo para análise estática. "
        "Limite de 20 MB. Use /start para voltar ao menu."
    )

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



async def show_import_review(query, context):
    st = context.user_data.get("import_pending")
    if not st:
        await query.edit_message_text("Importação expirada. Envie o arquivo novamente.")
        return
    changes = st["changes"]
    selected = st["selected"]
    page_size = 6
    pages = max(1, (len(changes) + page_size - 1) // page_size)
    page = max(0, min(st.get("page", 0), pages - 1))
    st["page"] = page
    lines = [
        "REVISÃO DOS CAMPOS", f"Selecionados: {len(selected)} de {len(changes)}",
        f"Página {page + 1}/{pages}", "☑ marcado = aplicar; ☐ = ignorar", ""
    ]
    buttons = []
    for i in range(page * page_size, min((page + 1) * page_size, len(changes))):
        c = changes[i]
        mark = "☑" if i in selected else "☐"
        buttons.append([green_button(f"{mark} {c['path']}"[:60], f"imptog:{i}")])
        before = json.dumps(c["before"], ensure_ascii=False)[:45]
        after = json.dumps(c["after"], ensure_ascii=False)[:45]
        lines.append(f"{i+1}. {c['path']}\n   {before} → {after}")
    nav = []
    if page:
        nav.append(green_button("⬅️ Anterior", f"imppage:{page-1}"))
    if page + 1 < pages:
        nav.append(green_button("Próxima ➡️", f"imppage:{page+1}"))
    if nav:
        buttons.append(nav)
    buttons.extend([
        [green_button("Confirmar seleção", "impapply")],
        [green_button("Cancelar", "impcancel")]
    ])
    await query.edit_message_text(
        "\n".join(lines)[:3900], reply_markup=InlineKeyboardMarkup(buttons)
    )

async def button_handler(update: Update, context: ContextTypes.DEFAULT_TYPE):
    query = update.callback_query
    await query.answer()
    choice = query.data
    user_id = str(update.effective_user.id)

    if choice == "home":
        await show_home(query, context)

    elif choice in ("import_config", "import_disabled"):
        context.user_data.pop("waiting_for", None)
        context.user_data.pop("import_pending", None)
        await query.edit_message_text(
            "📥 IMPORTAR CONFIGURAÇÃO\\n"
            "━━━━━━━━━━━━━━━━━━\\n\\n"
            "⛔ RECURSO DESATIVADO\\n\\n"
            "A importação de configurações está temporariamente desativada.",
            reply_markup=back_button()
        )
    elif choice == "__import_config_old":
        context.user_data["waiting_for"] = "import_config"
        await query.edit_message_text(
            "📥 IMPORTAR CONFIGURAÇÃO\\n"
            "━━━━━━━━━━━━━━━━━━\\n\\n"
            "Envie o arquivo para análise.\\n"
            "Formatos: JSON, TXT, ZIP, XML, INI, EHI e NPV.\\n\\n"
            "O arquivo será analisado antes de qualquer alteração. "
            "Nada será salvo sem sua confirmação.",
            reply_markup=back_button()
        )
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
            label = f"✏️ {version} — {link_id[:8]}"
            buttons.append([
                green_button(label[:32], "edit:" + link_id),
                InlineKeyboardButton(
                    "🗑️ Excluir",
                    callback_data="delask:" + link_id,
                    api_kwargs={"style": "danger"}
                )
            ])

        buttons.append([green_button("⬅️ Menu principal", "home")])

        await query.edit_message_text(
            "📁 SEUS JSONS\n"
            "━━━━━━━━━━━━━━━━━━\n\n"
            "Selecione um JSON para ver, editar ou atualizar.\n"
            "O endereço permanente será preservado.",
            reply_markup=InlineKeyboardMarkup(buttons)
        )

    elif choice == "impcancel":
        context.user_data.pop("import_pending", None)
        context.user_data.pop("waiting_for", None)
        await query.edit_message_text("Importação cancelada; nada foi alterado.")
    elif choice.startswith("impdst:"):
        st = context.user_data.get("import_pending")
        if not st or st.get("stage") != "destination":
            await query.edit_message_text("Importação expirada. Envie o arquivo novamente.")
            return
        lid = choice[len("impdst:"):]
        uid = str(update.effective_user.id)
        with connect() as con:
            row = con.execute(
                "SELECT content FROM links WHERE id=? AND user_id=?", (lid, uid)
            ).fetchone()
        if not row:
            await query.edit_message_text("JSON não encontrado na sua conta.")
            return
        try:
            current = json.loads(row[0])
            changes = comparar(current, st["imported"])
        except Exception as exc:
            await query.edit_message_text(f"Erro na comparação: {str(exc)[:150]}")
            return
        if not changes:
            context.user_data.pop("import_pending", None)
            await query.edit_message_text("Nenhuma diferença encontrada. JSON preservado.")
            return
        st.update(target_id=lid, snapshot=row[0], changes=changes,
                  selected=set(range(len(changes))), page=0, stage="review")
        await show_import_review(query, context)
    elif choice.startswith("imptog:"):
        st = context.user_data.get("import_pending")
        if not st or st.get("stage") != "review":
            await query.edit_message_text("Revisão expirada.")
            return
        try:
            i = int(choice.split(":", 1)[1])
            if not 0 <= i < len(st["changes"]):
                raise ValueError()
        except ValueError:
            await query.answer("Campo inválido.", show_alert=True)
            return
        if i in st["selected"]:
            st["selected"].remove(i)
        else:
            st["selected"].add(i)
        await show_import_review(query, context)
    elif choice.startswith("imppage:"):
        st = context.user_data.get("import_pending")
        if not st or st.get("stage") != "review":
            await query.edit_message_text("Revisão expirada.")
            return
        st["page"] = int(choice.split(":", 1)[1])
        await show_import_review(query, context)
    elif choice == "impapply":
        st = context.user_data.get("import_pending")
        if not st or st.get("stage") != "review":
            await query.edit_message_text("Revisão expirada.")
            return
        if not st["selected"]:
            await query.answer("Marque ao menos um campo.", show_alert=True)
            return
        st["stage"] = "confirm"
        await query.edit_message_text(
            f"Confirmar atualização de {len(st['selected'])} campo(s)?\n"
            "Será criado backup do JSON anterior.",
            reply_markup=InlineKeyboardMarkup([
                [green_button("SIM, SALVAR", "impconfirm")],
                [green_button("Voltar aos campos", "impreview")],
                [green_button("Cancelar", "impcancel")]
            ])
        )
    elif choice == "impreview":
        st = context.user_data.get("import_pending")
        if not st or st.get("stage") != "confirm":
            await query.edit_message_text("Revisão expirada.")
            return
        st["stage"] = "review"
        await show_import_review(query, context)
    elif choice == "impconfirm":
        st = context.user_data.get("import_pending")
        if not st or st.get("stage") != "confirm":
            await query.edit_message_text("Confirmação expirada.")
            return
        uid, lid = str(update.effective_user.id), st["target_id"]
        try:
            with connect() as con:
                con.execute("BEGIN IMMEDIATE")
                row = con.execute(
                    "SELECT content FROM links WHERE id=? AND user_id=?", (lid, uid)
                ).fetchone()
                if not row or row[0] != st["snapshot"]:
                    con.rollback()
                    await query.edit_message_text(
                        "O JSON mudou durante a revisão. Importe novamente."
                    )
                    return
                current = json.loads(row[0])
                result = validar_json(aplicar(current, st["changes"], sorted(st["selected"])))
                old_version = str(current.get("Version", "1.0.0"))
                try:
                    v = [int(x) for x in old_version.split(".")]
                    if len(v) != 3:
                        raise ValueError()
                    v[2] += 1
                    result["Version"] = ".".join(map(str, v))
                except ValueError:
                    result["Version"] = "1.0.1"
                import time
                result["UrlUpdate"] = f"https://paste.lsnet.shop/raw/{lid}"
                raw = json.dumps(result, ensure_ascii=False, separators=(",", ":"), allow_nan=False)
                if len(raw.encode("utf-8")) > 256 * 1024:
                    con.rollback()
                    await query.edit_message_text("JSON final excede 256 KB.")
                    return
                con.execute("""
                    CREATE TABLE IF NOT EXISTS link_backups (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        link_id TEXT NOT NULL, content TEXT NOT NULL,
                        saved_by TEXT, created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
                    )
                """)
                con.execute(
                    "INSERT INTO link_backups(link_id,content,saved_by) VALUES(?,?,?)",
                    (lid, row[0], uid)
                )
                cur = con.execute(
                    "UPDATE links SET content=?,updated_at=CURRENT_TIMESTAMP "
                    "WHERE id=? AND user_id=?", (raw, lid, uid)
                )
                if cur.rowcount != 1:
                    con.rollback()
                    await query.edit_message_text("Não foi possível salvar.")
                    return
                con.commit()
            count = len(st["selected"])
            context.user_data.pop("import_pending", None)
            context.user_data.pop("waiting_for", None)
            await query.edit_message_text(
                f"JSON atualizado!\nVersão: {result['Version']}\n"
                f"Campos aplicados: {count}\nBackup anterior criado.\n"
                f"Link permanente: https://paste.lsnet.shop/raw/{lid}",
                reply_markup=InlineKeyboardMarkup([
                    [green_button("Meus JSONs", "updates")],
                    [green_button("Menu principal", "home")]
                ])
            )
        except Exception as exc:
            await query.edit_message_text(f"Falha ao salvar: {str(exc)[:200]}")

    elif choice.startswith("delask:"):
        link_id = choice[len("delask:"):]
        with connect() as con:
            row = con.execute(
                "SELECT id FROM links WHERE id=? AND user_id=?",
                (link_id, user_id)
            ).fetchone()

        if not row:
            await query.edit_message_text(
                "❌ JSON não encontrado na sua lista.",
                reply_markup=back_button()
            )
            return

        await query.edit_message_text(
            "⚠️ CONFIRMAR EXCLUSÃO\n\n"
            f"Link: {link_id}\n\n"
            "Esta ação removerá o JSON do servidor. "
            "Os clientes que dependem desse link deixarão de acessá-lo.\n\n"
            "Deseja realmente excluir?",
            reply_markup=InlineKeyboardMarkup([
                [
                    InlineKeyboardButton("🗑️ Sim, excluir", callback_data="delconfirm:" + link_id),
                    InlineKeyboardButton("❌ Cancelar", callback_data="files")
                ]
            ])
        )

    elif choice.startswith("delconfirm:"):
        link_id = choice[len("delconfirm:"):]
        with connect() as con:
            cur = con.execute(
                "DELETE FROM links WHERE id=? AND user_id=?",
                (link_id, user_id)
            )
            deleted = cur.rowcount
            con.commit()

        if deleted:
            await query.edit_message_text(
                "✅ JSON excluído com sucesso.",
                reply_markup=InlineKeyboardMarkup([
                    [green_button("📁 Meus arquivos e links", "files")],
                    [green_button("⬅️ Menu principal", "home")]
                ])
            )
        else:
            await query.edit_message_text(
                "❌ JSON não encontrado ou não pertence à sua conta.",
                reply_markup=back_button()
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
    if waiting == "vpn_analysis":
        filename = Path(doc.file_name).name
        if doc.file_size and doc.file_size > 20 * 1024 * 1024:
            await update.effective_message.reply_text("Limite: 20 MB.")
            return
        temp = BASE / ("vpn_" + secrets.token_hex(8))
        txt_path = BASE / ("vpn_report_" + secrets.token_hex(6) + ".txt")
        json_path = BASE / ("vpn_report_" + secrets.token_hex(6) + ".json")
        try:
            await update.effective_message.reply_text("⏳ Analisando arquivo...")
            tg_file = await doc.get_file()
            await tg_file.download_to_drive(custom_path=str(temp))
            txt, js = analyze_document(temp, filename)
            txt_path.write_text(txt, encoding="utf-8")
            json_path.write_text(js, encoding="utf-8")
            await update.effective_message.reply_document(
                document=str(txt_path), filename="relatorio_vpn.txt"
            )
            await update.effective_message.reply_document(
                document=str(json_path), filename="relatorio_vpn.json"
            )
        except Exception as exc:
            await update.effective_message.reply_text(
                "Falha na análise: " + str(exc)[:250]
            )
        finally:
            temp.unlink(missing_ok=True)
            txt_path.unlink(missing_ok=True)
            json_path.unlink(missing_ok=True)
            context.user_data.pop("waiting_for", None)
        return
    if waiting == "import_config":
        filename = doc.file_name
        allowed = (".json", ".txt", ".zip", ".xml", ".ini", ".ehi", ".npv")
        if not filename.lower().endswith(allowed):
            await update.effective_message.reply_text("Formato não aceito.")
            return
        if not doc.file_size or doc.file_size > 2 * 1024 * 1024:
            await update.effective_message.reply_text("Limite: 2 MB por arquivo.")
            return
        temp_import = BASE / ("import_" + secrets.token_hex(8))
        try:
            tg_file = await doc.get_file()
            await tg_file.download_to_drive(custom_path=str(temp_import))
            arquivos = parse_file(filename, temp_import.read_bytes())
            candidatos = [(n, d) for n, d in arquivos if isinstance(d, dict)]
            if not candidatos:
                await update.effective_message.reply_text(
                    "Não encontrei um objeto JSON válido no arquivo."
                )
                return
            nome, importado = candidatos[0]
            # Para arquivos de configuração encapsulados, prioriza document.configs.
            documento = importado.get("document")
            if isinstance(documento, dict) and isinstance(documento.get("configs"), list):
                importado = {"document": documento}
                nome = str(nome) + " (document.configs)"
            uid = str(update.effective_user.id)
            with connect() as con:
                rows = con.execute(
                    "SELECT id, content FROM links WHERE user_id=? "
                    "ORDER BY updated_at DESC LIMIT 20", (uid,)
                ).fetchall()
            if not rows:
                await update.effective_message.reply_text(
                    "Publique um JSON primeiro para escolher o destino."
                )
                return
            context.user_data["import_pending"] = {
                "imported": importado, "source": nome, "stage": "destination"
            }
            buttons = []
            for lid, content in rows:
                try:
                    version = json.loads(content).get("Version", "?")
                except (ValueError, AttributeError):
                    version = "?"
                buttons.append([green_button(
                    f"Versão {version} — {lid[:12]}"[:60], "impdst:" + lid
                )])
            buttons.append([green_button("Cancelar", "impcancel")])
            await update.effective_message.reply_text(
                f"Arquivo analisado: {filename}\nObjeto escolhido: {nome}\n"
                "Selecione o JSON de destino. Nada será salvo ainda.",
                reply_markup=InlineKeyboardMarkup(buttons)
            )
        except Exception as exc:
            await update.effective_message.reply_text(
                f"Falha ao analisar arquivo: {str(exc)[:200]}"
            )
        finally:
            try:
                temp_import.unlink(missing_ok=True)
            except OSError:
                pass
        return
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
    app.add_handler(CommandHandler("analisar", analyze_command))
    app.add_handler(CallbackQueryHandler(button_handler))
    app.add_handler(MessageHandler(filters.Document.ALL, receive_document))
    app.add_handler(MessageHandler(filters.TEXT & ~filters.COMMAND, receive_text))
    app.add_handler(MessageHandler(filters.ALL, unknown))
    print("JSON LINK BOT iniciado.", flush=True)
    app.run_polling()


if __name__ == "__main__":
    main()
