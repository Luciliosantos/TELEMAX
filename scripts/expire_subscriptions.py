#!/usr/bin/env python3
"""Expira assinaturas Bot Vendas VPN independentemente do tráfego web."""
import argparse
import os
import sqlite3
from datetime import datetime, timezone

DEFAULT_DB = "/opt/telemax/app/telemax/instance/telemax.db"


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--db", default=os.environ.get("DATABASE_PATH", DEFAULT_DB))
    parser.add_argument("--now", help="UTC YYYY-MM-DD HH:MM:SS; usado somente em testes controlados")
    parser.add_argument("--dry-run", action="store_true")
    args = parser.parse_args()
    stamp = args.now or datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")
    datetime.strptime(stamp, "%Y-%m-%d %H:%M:%S")
    db = sqlite3.connect(args.db, timeout=20)
    try:
        db.execute("PRAGMA busy_timeout=20000")
        rows = db.execute("SELECT id, user_id FROM bv_subscriptions WHERE status='ativa' AND ends_at <= ?", (stamp,)).fetchall()
        if args.dry_run:
            print("dry-run: %d assinatura(s) vencida(s) em %s" % (len(rows), stamp))
            return
        if not rows:
            print("0 assinaturas vencidas em %s" % stamp)
            return
        ids = [r[0] for r in rows]
        users = sorted(set(r[1] for r in rows))
        with db:
            db.executemany("UPDATE bv_subscriptions SET status='expirada', updated_at=? WHERE id=? AND status='ativa' AND ends_at <= ?", [(stamp, sid, stamp) for sid in ids])
            db.executemany("UPDATE bv_client_config SET bot_status='stopped', bot_error='', updated_at=? WHERE user_id=?", [(stamp, uid) for uid in users])
        print("%d assinatura(s) expirada(s); %d bot(s) marcado(s) como parado(s) em %s" % (len(rows), len(users), stamp))
    finally:
        db.close()


if __name__ == "__main__":
    main()
