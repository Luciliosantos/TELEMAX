"""Ferramentas utilitarias do painel TeleMax."""
import io
import socket
import segno
from flask import Blueprint, abort, g, make_response, redirect, render_template, request, url_for
from ..security import csrf_ok
bp = Blueprint("ferramentas", __name__, url_prefix="/ferramentas")
@bp.before_request
def require_login():
    if not g.get("user"):
        return redirect(url_for("auth.login", next=request.path))
@bp.route("/")
def home():
    return render_template("ferramentas/index.html")
@bp.route("/qrcode.svg", methods=["POST"])
def qrcode_svg():
    if not csrf_ok(): abort(400)
    value = (request.form.get("value") or "").strip()
    if not value or len(value) > 2000: abort(400)
    qr = segno.make(value, error="m", micro=False)
    out = io.BytesIO()
    qr.save(out, kind="svg", scale=8, border=2, dark="#07152f", light="#ffffff")
    response = make_response(out.getvalue())
    response.headers["Content-Type"] = "image/svg+xml; charset=utf-8"
    response.headers["Content-Disposition"] = 'inline; filename="telemax-qrcode.svg"'
    response.headers["Cache-Control"] = "no-store"
    return response
@bp.route("/dns", methods=["POST"])
def dns_lookup():
    if not csrf_ok(): abort(400)
    host = (request.form.get("host") or "").strip().rstrip(".")
    if not host or len(host) > 253 or any(c.isspace() for c in host):
        return {"ok": False, "error": "Informe um domínio ou endereço IP válido."}, 400
    try:
        results = socket.getaddrinfo(host, None, proto=socket.IPPROTO_TCP)
        return {"ok": True, "host": host, "addresses": sorted({item[4][0] for item in results})}
    except (socket.gaierror, UnicodeError):
        return {"ok": False, "error": "Não foi possível resolver esse domínio/IP via DNS."}, 200

@bp.route("/pdf/merge", methods=["POST"])
def pdf_merge():
    if not csrf_ok(): abort(400)
    from pypdf import PdfReader, PdfWriter
    files = request.files.getlist("files")
    if len(files) < 2 or len(files) > 20:
        return {"error": "Selecione de 2 a 20 arquivos PDF."}, 400
    writer = PdfWriter()
    try:
        for f in files:
            if not f.filename.lower().endswith(".pdf"): return {"error": "Todos os arquivos devem ser PDF."}, 400
            reader = PdfReader(f.stream)
            if reader.is_encrypted: return {"error": "PDF protegido por senha não pode ser unido."}, 400
            for page in reader.pages: writer.add_page(page)
        out = io.BytesIO(); writer.write(out); out.seek(0)
        response = make_response(out.getvalue())
        response.headers["Content-Type"] = "application/pdf"
        response.headers["Content-Disposition"] = 'attachment; filename="telemax-pdfs-unidos.pdf"'
        response.headers["Cache-Control"] = "no-store"
        return response
    except Exception:
        return {"error": "Não foi possível unir os PDFs. Verifique se os arquivos estão válidos."}, 400

@bp.route("/pdf/split", methods=["POST"])
def pdf_split():
    if not csrf_ok(): abort(400)
    from pypdf import PdfReader, PdfWriter
    f = request.files.get("file")
    pages = (request.form.get("pages") or "").strip()
    if not f or not f.filename.lower().endswith(".pdf"): return {"error": "Envie um arquivo PDF."}, 400
    try:
        reader = PdfReader(f.stream)
        if reader.is_encrypted: return {"error": "PDF protegido por senha não é suportado."}, 400
        selected = []
        for part in pages.split(","):
            if "-" in part:
                a,b = [int(x.strip()) for x in part.split("-",1)]
                selected.extend(range(a,b+1))
            elif part.strip(): selected.append(int(part.strip()))
        if not selected or len(selected)>300 or any(n<1 or n>len(reader.pages) for n in selected):
            return {"error": f"Informe páginas válidas entre 1 e {len(reader.pages)}. Ex.: 1,3-5."}, 400
        writer=PdfWriter()
        for n in selected: writer.add_page(reader.pages[n-1])
        out=io.BytesIO(); writer.write(out); out.seek(0)
        response=make_response(out.getvalue())
        response.headers["Content-Type"]="application/pdf"
        response.headers["Content-Disposition"]='attachment; filename="telemax-paginas.pdf"'
        response.headers["Cache-Control"]="no-store"
        return response
    except Exception:
        return {"error": "Não foi possível extrair as páginas. Confira a numeração."}, 400

@bp.route("/http-check", methods=["POST"])
def http_check():
    if not csrf_ok(): abort(400)
    import ipaddress
    import socket
    from urllib.parse import urlparse
    from urllib.request import Request, build_opener, HTTPRedirectHandler
    raw = (request.form.get("url") or "").strip()
    if not raw.startswith(("http://", "https://")):
        return {"ok": False, "error": "Informe uma URL começando com http:// ou https://."}, 400
    try:
        parsed = urlparse(raw)
        if not parsed.hostname or parsed.port not in (None, 80, 443):
            return {"ok": False, "error": "URL ou porta inválida."}, 400
        addresses = {item[4][0] for item in socket.getaddrinfo(parsed.hostname, parsed.port or (443 if parsed.scheme == "https" else 80), type=socket.SOCK_STREAM)}
        if not addresses or any(not ipaddress.ip_address(addr).is_global for addr in addresses):
            return {"ok": False, "error": "Endereço privado ou não público bloqueado por segurança."}, 400
        class NoRedirect(HTTPRedirectHandler):
            def redirect_request(self, req, fp, code, msg, headers, newurl):
                return None
        opener = build_opener(NoRedirect)
        req = Request(raw, headers={"User-Agent": "TeleMax-HTTP-Check/1.0"}, method="HEAD")
        try:
            response = opener.open(req, timeout=8)
            status = response.status
            headers = dict(response.headers.items())
        except Exception as exc:
            code = getattr(exc, "code", None)
            if code:
                status = code
                headers = dict(getattr(exc, "headers", {}).items())
            else:
                raise
        safe = {k: v for k, v in headers.items() if k.lower() in ("content-type", "content-length", "server", "cache-control", "location", "date", "strict-transport-security")}
        return {"ok": True, "url": raw, "status": status, "headers": safe, "ips": sorted(addresses)}
    except Exception:
        return {"ok": False, "error": "Não foi possível conectar. Verifique o endereço e tente novamente."}, 200
