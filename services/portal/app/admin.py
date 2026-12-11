"""Portal administration CLI (Phase 9a, D-36). Run inside the portal-app container:

  docker compose exec portal-app python -m app.admin <command> ...

  create-user --role doctor|lab_staff|branch_staff|security_admin|patient --email E --name "N" [--phone P]
              asks for the new account's password twice (typed by a person, never shown or logged);
              --password-stdin reads it from standard input instead (automated tests, throwaway accounts)
  grant-report R-0001 --email E      release a signed report to a patient account
  revoke-report R-0001 --email E     take the access away again
  list-users                         e-mail, role, state (no password hashes)
  set-branch --email E --branch BR-nn   a patient's home branch (D-43)
  set-email --email OLD --new NEW    change an account's sign-in e-mail (signs it out everywhere; password unchanged)
  unlock --email E | disable --email E | enable --email E | delete-user --email E
  verify-audit                       check the hash chain of the security audit log
Every change is written to the security audit log with actor "cli".
"""
import argparse
import getpass
import os
import sys

from app import security as sec, store
from app.store import ROLES, audit

ID_OK = __import__("re").compile(r"^R-[0-9]{4}$")


def need_user(c, email):
    u = store.user_by_email(c, email)
    if u is None:
        sys.exit(f"ERROR: no account with e-mail {email}")
    return u


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="python -m app.admin")
    sp = ap.add_subparsers(dest="cmd", required=True)
    p = sp.add_parser("create-user")
    p.add_argument("--role", required=True, choices=list(ROLES))
    p.add_argument("--email", required=True)
    p.add_argument("--name", required=True)
    p.add_argument("--phone", default="")
    p.add_argument("--branch", default="", help="branch code for branch_staff, e.g. BR-01 (must match the PC's device certificate)")
    p.add_argument("--password-stdin", action="store_true")
    for name in ("grant-report", "revoke-report"):
        q = sp.add_parser(name)
        q.add_argument("report")
        q.add_argument("--email", required=True)
    sp.add_parser("list-users")
    q = sp.add_parser("set-branch")
    q.add_argument("--email", required=True)
    q.add_argument("--branch", required=True, choices=["BR-01", "BR-02", "BR-03"])
    q = sp.add_parser("set-email")
    q.add_argument("--email", required=True)
    q.add_argument("--new", required=True)
    for name in ("unlock", "disable", "enable", "delete-user"):
        sp.add_parser(name).add_argument("--email", required=True)
    sp.add_parser("verify-audit")
    a = ap.parse_args(argv)

    store.init()
    c = store.connect()
    if a.cmd == "create-user":
        email = a.email.strip().lower()
        if not sec.EMAIL_RE.match(email):
            sys.exit("ERROR: not a valid e-mail address")
        if a.password_stdin:
            pw = sys.stdin.readline().rstrip("\r\n")  # \r too: Windows PowerShell pipes end lines with CRLF
        else:
            pw = getpass.getpass(f"New password for {email}: ")
            if getpass.getpass("Repeat it: ") != pw:
                sys.exit("ERROR: the two passwords differ; nothing created")
        if (problem := sec.password_problem(pw, email)):
            sys.exit(f"ERROR: {problem}")
        branch = a.branch.strip().upper() or None
        if (a.role == "branch_staff") != bool(branch) or (branch and not __import__("re").match(r"^BR-[0-9]{2}$", branch)):
            sys.exit("ERROR: --branch BR-nn is required for branch_staff, and only for branch_staff")
        uid = store.create_user(c, email, a.name.strip(), a.phone.strip(), a.role, sec.hash_password(pw), "cli", branch)
        if uid is None:
            sys.exit(f"ERROR: an account with e-mail {email} already exists")
        audit("admin.user.create", actor="cli", user_id=uid, role=a.role, **({"branch": branch} if branch else {}))
        print(f"created account {uid}: {email} ({ROLES[a.role][0]})")
    elif a.cmd in ("grant-report", "revoke-report"):
        if not ID_OK.match(a.report):
            sys.exit("ERROR: report numbers look like R-0001")
        u = need_user(c, a.email)
        if u["role"] not in ("patient", "doctor"):
            sys.exit("ERROR: reports are released only to patient or doctor accounts")
        if a.cmd == "grant-report":
            if not os.path.isfile(f"{os.environ.get('REPORTS_DIR', '/reports')}/signed/{a.report}.pdf"):
                sys.exit(f"ERROR: {a.report} is not signed yet; only signed reports can be released")
            new = store.grant(c, a.report, u["id"], "cli")
            audit("admin.report.grant", actor="cli", report=a.report, user_id=u["id"])
            print(f"{a.report} released to {u['email']}" + ("" if new else " (already released)"))
        else:
            c.execute("DELETE FROM report_access WHERE report_id=? AND user_id=?", (a.report, u["id"]))
            audit("admin.report.revoke", actor="cli", report=a.report, user_id=u["id"])
            print(f"{a.report} no longer available to {u['email']}")
    elif a.cmd == "list-users":
        t = store.now()
        for u in c.execute("SELECT * FROM users ORDER BY id"):
            state = "disabled" if u["disabled"] else ("locked" if u["locked_until"] > t else "active")
            print(f"{u['id']:>4}  {u['email']:<40} {u['role']:<15} {(u['branch'] or ''):<6} {state:<8} created by {u['created_by']}")
    elif a.cmd == "set-branch":
        u = need_user(c, a.email)
        if u["role"] != "patient":
            sys.exit("ERROR: set-branch is for patient accounts; a branch staff member's branch is fixed at creation")
        store.set_branch(c, u["id"], a.branch)
        audit("admin.patient.branch", actor="cli", user_id=u["id"], branch=a.branch)
        print(f"{u['email']}: home branch {a.branch}")
    elif a.cmd == "set-email":
        u = need_user(c, a.email)
        new = a.new.strip().lower()
        if not sec.EMAIL_RE.match(new) or len(new) > 120:
            sys.exit("ERROR: not a valid e-mail address")
        if not new.endswith(".test"):
            sys.exit("ERROR: lab accounts use .test e-mail addresses only")
        if store.user_by_email(c, new):
            sys.exit(f"ERROR: an account with e-mail {new} already exists")
        c.execute("UPDATE users SET email=? WHERE id=?", (new, u["id"]))
        c.execute("DELETE FROM sessions WHERE user_id=?", (u["id"],))
        # the audit log keeps only hash prefixes of e-mail addresses (privacy, T-27)
        audit("admin.user.email", actor="cli", user_id=u["id"], old_email_sha256=sec.token_hash(u["email"])[:16],
              new_email_sha256=sec.token_hash(new)[:16])
        print(f"{u['email']} -> {new} (signed out; password unchanged)")
    elif a.cmd in ("unlock", "disable", "enable"):
        u = need_user(c, a.email)
        sql = {"unlock": "UPDATE users SET failed=0, locked_until=0 WHERE id=?",
               "disable": "UPDATE users SET disabled=1 WHERE id=?",
               "enable": "UPDATE users SET disabled=0 WHERE id=?"}[a.cmd]
        c.execute(sql, (u["id"],))
        if a.cmd == "disable":
            c.execute("DELETE FROM sessions WHERE user_id=?", (u["id"],))
        audit(f"admin.user.{a.cmd}", actor="cli", user_id=u["id"])
        print(f"{a.cmd}: {u['email']}")
    elif a.cmd == "delete-user":
        u = need_user(c, a.email)
        c.execute("DELETE FROM users WHERE id=?", (u["id"],))
        audit("admin.user.delete", actor="cli", user_id=u["id"])
        print(f"deleted: {u['email']}")
    elif a.cmd == "verify-audit":
        ok, n, head = store.verify_audit()
        print(f"audit chain {'OK' if ok else 'BROKEN'}: {n} entries; {'head ' + head[:16] if ok else head}")
        return 0 if ok else 1
    c.close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
