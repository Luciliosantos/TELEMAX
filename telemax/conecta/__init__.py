"""Módulo CONECTA integrado ao TELEMAX: gestão de configurações de apps VPN."""
import json, re, secrets
from flask import Blueprint, abort, flash, g, redirect, render_template, request, url_for, make_response
from ..db import query, execute
from ..security import csrf_ok, audit, now

bp = Blueprint('conecta', __name__, url_prefix='/conecta')
public_bp = Blueprint('conecta_public', __name__)

@bp.before_request
def require_login():
    if not g.get('user'):
        return redirect(url_for('auth.login', next=request.path))

def _owner(): return int(g.user['id'])

def _settings():
    row = query('SELECT * FROM conecta_settings WHERE owner_id=?', (_owner(),), one=True)
    if row: return row
    folder = 'u' + secrets.token_hex(8)
    execute('INSERT INTO conecta_settings(owner_id,update_folder) VALUES(?,?)', (_owner(), folder))
    return query('SELECT * FROM conecta_settings WHERE owner_id=?', (_owner(),), one=True)

def _bad_csrf():
    if not csrf_ok():
        flash('Sessão expirada. Atualize a página e tente novamente.', 'erro')
        return True
    return False

def _form(name): return (request.form.get(name) or '').strip()

@bp.get('/')
def home():
    s = _settings()
    servers = query('SELECT * FROM conecta_servers WHERE owner_id=? ORDER BY id DESC', (_owner(),))
    payloads = query('SELECT * FROM conecta_payloads WHERE owner_id=? ORDER BY id DESC', (_owner(),))
    ports = query('SELECT * FROM conecta_ports WHERE owner_id=? ORDER BY id DESC', (_owner(),))
    sms = query('SELECT * FROM conecta_sms WHERE owner_id=?', (_owner(),), one=True)
    edit_payload = None
    edit_id = request.args.get('editar', type=int)
    if edit_id:
        edit_payload = query('SELECT * FROM conecta_payloads WHERE id=? AND owner_id=?', (edit_id, _owner()), one=True)
        if not edit_payload:
            flash('Rede não encontrada.', 'erro')
    return render_template('conecta/index.html', settings=s, servers=servers, payloads=payloads, ports=ports, sms=sms, edit_payload=edit_payload)

@bp.post('/servidores/salvar')
def save_server():
    if _bad_csrf(): return redirect(url_for('conecta.home'))
    sid=request.form.get('id', type=int); name=_form('name')
    if not name: flash('Informe o nome do servidor.', 'erro')
    else:
        vals=(name,_form('type') or 'premium',_form('flag') or 'br.png',_form('server_ip'),_form('check_user'),request.form.get('server_port',22,type=int),request.form.get('ssl_port',443,type=int),_form('username'),_form('password'))
        if sid:
            execute('UPDATE conecta_servers SET name=?,type=?,flag=?,server_ip=?,check_user=?,server_port=?,ssl_port=?,username=?,password=? WHERE id=? AND owner_id=?', vals+(sid,_owner()))
        else:
            try: execute('INSERT INTO conecta_servers(name,type,flag,server_ip,check_user,server_port,ssl_port,username,password,owner_id) VALUES(?,?,?,?,?,?,?,?,?,?)', vals+(_owner(),))
            except Exception: flash('Já existe um servidor com esse nome.', 'erro'); return redirect(url_for('conecta.home'))
        audit(_owner(),'conecta_server_save','conecta_server',sid or 0,ip=request.remote_addr); flash('Servidor salvo.', 'ok')
    return redirect(url_for('conecta.home'))

@bp.post('/servidores/<int:sid>/excluir')
def delete_server(sid):
    if _bad_csrf(): return redirect(url_for('conecta.home'))
    execute('DELETE FROM conecta_servers WHERE id=? AND owner_id=?',(sid,_owner())); audit(_owner(),'conecta_server_delete','conecta_server',sid,ip=request.remote_addr); flash('Servidor excluído.', 'ok'); return redirect(url_for('conecta.home'))

@bp.post('/payloads/salvar')
def save_payload():
    if _bad_csrf(): return redirect(url_for('conecta.home'))
    pid=request.form.get('id',type=int); name=_form('name')
    if not name: flash('Informe o nome da payload.', 'erro')
    else:
        vals=(name,_form('flag') or 'vivo',_form('payload'),_form('sni'),_form('tls_ip'),_form('proxy_ip'),_form('proxy_port'),_form('info') or 'Proxy')
        if pid: execute('UPDATE conecta_payloads SET name=?,flag=?,payload=?,sni=?,tls_ip=?,proxy_ip=?,proxy_port=?,info=? WHERE id=? AND owner_id=?',vals+(pid,_owner()))
        else:
            try: execute('INSERT INTO conecta_payloads(name,flag,payload,sni,tls_ip,proxy_ip,proxy_port,info,owner_id) VALUES(?,?,?,?,?,?,?,?,?)',vals+(_owner(),))
            except Exception: flash('Já existe uma payload com esse nome.', 'erro'); return redirect(url_for('conecta.home'))
        audit(_owner(),'conecta_payload_save','conecta_payload',pid or 0,ip=request.remote_addr); flash('Payload salva.', 'ok')
    return redirect(url_for('conecta.home'))

@bp.post('/payloads/<int:pid>/excluir')
def delete_payload(pid):
    if _bad_csrf(): return redirect(url_for('conecta.home'))
    execute('DELETE FROM conecta_payloads WHERE id=? AND owner_id=?',(pid,_owner())); audit(_owner(),'conecta_payload_delete','conecta_payload',pid,ip=request.remote_addr); flash('Payload excluída.', 'ok'); return redirect(url_for('conecta.home'))

@bp.post('/portas/salvar')
def save_port():
    if _bad_csrf(): return redirect(url_for('conecta.home'))
    port=_form('port')
    if not port: flash('Informe a porta.', 'erro')
    else:
        try: execute('INSERT INTO conecta_ports(owner_id,port) VALUES(?,?)',(_owner(),port)); flash('Porta adicionada.', 'ok')
        except Exception: flash('Essa porta já está cadastrada.', 'erro')
    return redirect(url_for('conecta.home'))

@bp.post('/portas/<int:pid>/excluir')
def delete_port(pid):
    if _bad_csrf(): return redirect(url_for('conecta.home'))
    execute('DELETE FROM conecta_ports WHERE id=? AND owner_id=?',(pid,_owner())); flash('Porta excluída.', 'ok'); return redirect(url_for('conecta.home'))

@bp.post('/configuracoes')
def save_settings():
    if _bad_csrf(): return redirect(url_for('conecta.home'))
    s=_settings(); version=_form('version')
    if not re.fullmatch(r'\d+(?:\.\d+){1,3}', version):
        flash('Informe uma versão válida, por exemplo 1.0.1.', 'erro')
        return redirect(url_for('conecta.home'))
    execute('UPDATE conecta_settings SET version=?,release_notes=?,email_feedback=?,contact_url=?,terms_url=?,check_user=? WHERE owner_id=?',(version,_form('release_notes'),_form('email_feedback'),_form('contact_url'),_form('terms_url'),_form('check_user') or '1',_owner()))
    audit(_owner(),'conecta_settings_save','conecta_settings',_owner(),ip=request.remote_addr); flash('Configurações salvas. Versão do aplicativo atualizada.', 'ok'); return redirect(url_for('conecta.home'))

@bp.post('/sms')
def save_sms():
    if _bad_csrf(): return redirect(url_for('conecta.home'))
    msg=_form('message'); row=query('SELECT revision FROM conecta_sms WHERE owner_id=?',(_owner(),),one=True)
    if row: execute('UPDATE conecta_sms SET message=?,revision=revision+1 WHERE owner_id=?',(msg,_owner()))
    else: execute('INSERT INTO conecta_sms(owner_id,message,revision) VALUES(?,?,1)',(_owner(),msg))
    flash('Mensagem SMS atualizada.', 'ok'); return redirect(url_for('conecta.home'))

@bp.get('/config.json')
def preview_config():
    return make_response(json.dumps(_build_config(),ensure_ascii=False,indent=2),200,{'Content-Type':'application/json; charset=utf-8'})

def _build_config():
    s=_settings(); uid=_owner()
    servers=query('SELECT name,type,flag,server_ip,check_user,server_port,ssl_port,username,password FROM conecta_servers WHERE owner_id=? ORDER BY id',(uid,))
    payloads=query('SELECT name,flag,payload,sni,tls_ip,proxy_ip,proxy_port,info FROM conecta_payloads WHERE owner_id=? ORDER BY id',(uid,))
    ports=query('SELECT port FROM conecta_ports WHERE owner_id=? ORDER BY id',(uid,))
    return {'Version':s['version'],'ReleaseNotes':s['release_notes'] or '', 'Sms':f"{request.url_root.rstrip('/')}/update/{s['update_folder']}/sms",'UrlUpdate':f"{request.url_root.rstrip('/')}/update/{s['update_folder']}/config",'EmailFeedback':s['email_feedback'] or '', 'UrlContato':s['contact_url'] or '', 'UrlTermos':s['terms_url'] or '', 'CheckUser':s['check_user'] or '1','Udp':[{'Porta':r['port']} for r in ports], 'Servers':[{'Name':r['name'],'TYPE':r['type'],'FLAG':r['flag'],'ServerIP':r['server_ip'],'CheckUser':r['check_user'],'ServerPort':r['server_port'],'SSLPort':r['ssl_port'],'USER':r['username'],'PASS':r['password']} for r in servers], 'Networks':[{'Name':r['name'],'FLAG':r['flag'],'Payload':r['payload'],'SNI':r['sni'],'TlsIP':r['tls_ip'],'ProxyIP':r['proxy_ip'],'ProxyPort':r['proxy_port'],'Info':r['info']} for r in payloads]}

@public_bp.get('/update/<folder>/config')
def public_config(folder):
    s=query('SELECT owner_id FROM conecta_settings WHERE update_folder=?',(folder,),one=True)
    if not s: abort(404)
    uid=s['owner_id']; owner=g.get('user')
    # Public endpoint: intentionally no login, as required by VPN clients.
    settings=query('SELECT * FROM conecta_settings WHERE owner_id=?',(uid,),one=True)
    servers=query('SELECT name,type,flag,server_ip,check_user,server_port,ssl_port,username,password FROM conecta_servers WHERE owner_id=? ORDER BY id',(uid,))
    payloads=query('SELECT name,flag,payload,sni,tls_ip,proxy_ip,proxy_port,info FROM conecta_payloads WHERE owner_id=? ORDER BY id',(uid,))
    ports=query('SELECT port FROM conecta_ports WHERE owner_id=? ORDER BY id',(uid,))
    base=request.url_root.rstrip('/')
    data={'Version':settings['version'],'ReleaseNotes':settings['release_notes'] or '', 'Sms':f'{base}/update/{folder}/sms','UrlUpdate':f'{base}/update/{folder}/config','EmailFeedback':settings['email_feedback'] or '', 'UrlContato':settings['contact_url'] or '', 'UrlTermos':settings['terms_url'] or '', 'CheckUser':settings['check_user'] or '1','Udp':[{'Porta':r['port']} for r in ports], 'Servers':[{'Name':r['name'],'TYPE':r['type'],'FLAG':r['flag'],'ServerIP':r['server_ip'],'CheckUser':r['check_user'],'ServerPort':r['server_port'],'SSLPort':r['ssl_port'],'USER':r['username'],'PASS':r['password']} for r in servers], 'Networks':[{'Name':r['name'],'FLAG':r['flag'],'Payload':r['payload'],'SNI':r['sni'],'TlsIP':r['tls_ip'],'ProxyIP':r['proxy_ip'],'ProxyPort':r['proxy_port'],'Info':r['info']} for r in payloads]}
    resp=make_response(json.dumps(data,ensure_ascii=False,indent=2),200,{'Content-Type':'application/json; charset=utf-8','Cache-Control':'no-store','X-Content-Type-Options':'nosniff'}); return resp

@public_bp.get('/update/<folder>/sms')
def public_sms(folder):
    s=query('SELECT owner_id FROM conecta_settings WHERE update_folder=?',(folder,),one=True)
    if not s: abort(404)
    row=query('SELECT message,revision FROM conecta_sms WHERE owner_id=?',(s['owner_id'],),one=True)
    if not row: return make_response('{}',200,{'Content-Type':'application/json'})
    return make_response(json.dumps({'SendMessage':str(row['revision']),'MyMessage':row['message']},ensure_ascii=False),200,{'Content-Type':'application/json; charset=utf-8','Cache-Control':'no-store'})
