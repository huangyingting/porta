#!/usr/bin/env python3
"""Command doubles used only inside test_automation.py's isolated checkout."""

from contextlib import contextmanager
import fcntl
import json
import os
from pathlib import Path
import shlex
import shutil
import subprocess
import sys
import time
import uuid


root = Path(os.environ["AUTOMATION_FIXTURE"]).resolve()
state_path = root / "state.json"
state_lock = (root / "state.lock").open("a")
name = Path(sys.argv[0]).name
args = sys.argv[1:]
code = 0


def safe(path):
    result = Path(path).resolve()
    if not result.is_relative_to(root):
        raise RuntimeError(f"mock refused path outside fixture: {result}")
    return result


def safe_link(path):
    candidate = Path(os.path.abspath(path))
    parent = candidate.parent.resolve()
    if not parent.is_relative_to(root):
        raise RuntimeError(f"mock refused path outside fixture: {candidate}")
    return parent / candidate.name


def load():
    fcntl.flock(state_lock, fcntl.LOCK_EX)
    return json.loads(state_path.read_text())


def save():
    replacement = state_path.with_suffix(".json.new")
    replacement.write_text(json.dumps(state))
    os.replace(replacement, state_path)


@contextmanager
def unlocked_state():
    global state
    # Pipeline producers and nested mocks need this same lock to make progress.
    save()
    fcntl.flock(state_lock, fcntl.LOCK_UN)
    try:
        yield
    finally:
        state = load()


state = load()
with (root / "commands.jsonl").open("a") as log:
    log.write(json.dumps([name, *args]) + "\n")


if name == "mktemp":
    directory = "-d" in args
    templates = [arg for arg in args if arg != "-d"]
    template = templates[0] if templates else str(root / "scratch" / "stage.XXXXXX")
    path = safe(template.replace("XXXXXX", uuid.uuid4().hex))
    if directory:
        path.mkdir(mode=0o700)
    else:
        path.touch(mode=0o600, exist_ok=False)
    print(path)
elif name == "systemctl":
    operation = args[0]
    units = [arg for arg in args[1:] if not arg.startswith("-")]
    active = state.setdefault("active", {})
    enabled = state.setdefault("enabled", {})
    if operation == "is-active":
        code = 0 if active.get(units[0], False) else 3
    elif operation == "is-enabled":
        value = enabled.get(units[0], "disabled")
        print(value)
        code = 0 if value.startswith("enabled") else 1
    elif operation == "cat":
        if units[0] == "docker.service":
            code = 1
        else:
            unit_path = root / "system/etc/systemd/system" / units[0]
            if unit_path.exists():
                print(unit_path.read_text())
            else:
                code = 1
    elif operation in ("stop", "start", "restart", "enable", "disable"):
        for unit in units:
            if operation in ("enable", "disable"):
                enabled[unit] = (
                    "enabled-runtime" if "--runtime" in args else "enabled"
                ) if operation == "enable" else "disabled"
                if "--now" not in args:
                    continue
            starting = operation in ("start", "restart")
            if unit == "porta.service" and not starting:
                helper = root / "system/usr/local/libexec/porta/server-down.sh"
                state.setdefault("stopped_helpers", []).append(
                    helper.read_text() if helper.exists() else None
                )
                if state.pop("flush_on_stop", False):
                    (root / "system/var/lib/porta/leases.json").write_text(
                        json.dumps({"leases": {"flushed": "10.66.0.3"}})
                    )
            if starting and unit == "porta.service":
                unit_text = (root / "system/etc/systemd/system/porta.service").read_text()
                if "Description=Porta VPN gateway" in unit_text:
                    state["new_started"] = True
                    for filename in ("leases.json", "clients.json", "usage.json"):
                        (root / "system/var/lib/porta" / filename).write_text("{}")
                    if state.pop("fail_start", False):
                        code = 1
            active[unit] = starting and code == 0
            if starting and unit == "porta-cert-sync.service":
                unit_path = root / "system/etc/systemd/system" / unit
                command = next(
                    line.removeprefix("ExecStart=")
                    for line in unit_path.read_text().splitlines()
                    if line.startswith("ExecStart=")
                )
                with unlocked_state():
                    code = subprocess.run(shlex.split(command), check=False).returncode
                active = state["active"]
                enabled = state["enabled"]
                active[unit] = False
    elif operation == "reload":
        for unit in units:
            if not active.get(unit):
                code = 1
            state.setdefault("reloaded", []).append(unit)
    elif operation != "daemon-reload":
        raise RuntimeError(f"unexpected systemctl call: {args}")
elif name == "sysctl":
    values = state.setdefault("sysctl", {})
    ignore_missing = "-e" in args
    operation = [arg for arg in args if arg not in ("-q", "-e")]
    if operation[0] == "-n":
        key = operation[1].replace("/", ".")
        if key in values:
            print(values[key])
        elif not ignore_missing:
            code = 1
    elif operation[0] == "-w":
        key, value = operation[1].split("=", 1)
        values[key.replace("/", ".")] = value
    elif operation[0] == "-p":
        for line in safe(operation[1]).read_text().splitlines():
            if line and not line.startswith("#"):
                key, value = line.split("=", 1)
                values[key.strip().replace("/", ".")] = value.strip()
elif name == "ip":
    ip_args = [arg for arg in args if arg != "-N"]
    if "show" in ip_args and state.get("fail_ip_list"):
        code = 2
    elif ip_args == ["-o", "link", "show"]:
        print("1: lo: <LOOPBACK,UP> mtu 65536")
        print("2: porta0: <POINTOPOINT,UP> mtu 1400")
    elif ip_args[:4] == ["-4", "route", "show", "default"]:
        print("default via 192.0.2.1 dev eth0")
    elif ip_args[:4] == ["-4", "route", "show", "table"]:
        table = ip_args[4]
        for route in state.get("ip_routes", {}).get(table, []):
            print(route)
    elif ip_args[:3] == ["-4", "rule", "show"]:
        numeric = "-N" in args
        table_names = state.get("rt_table_names", {})
        selectors = dict(zip(ip_args[3::2], ip_args[4::2]))
        for rule in state.get("ip_rules", []):
            if "priority" in selectors and not rule.startswith(selectors["priority"] + ":"):
                continue
            if "iif" in selectors and f" iif {selectors['iif']} " not in rule:
                continue
            if not numeric:
                for num, label in table_names.items():
                    if rule.endswith(f" lookup {num}"):
                        rule = rule[: -len(num)] + label
            print(rule)
    elif ip_args[:3] == ["-4", "-batch", "-"]:
        with unlocked_state():
            batch_lines = sys.stdin.read().splitlines()
        rules = state.setdefault("ip_rules", [])
        for raw_line in batch_lines:
            tokens = raw_line.split()
            if not tokens:
                continue
            if tokens[:2] == ["rule", "del"]:
                options = dict(zip(tokens[2::2], tokens[3::2]))
                prefix = f"{options['priority']}:"
                match = next(
                    (
                        rule for rule in rules
                        if rule.startswith(prefix) and f" iif {options['iif']} " in rule
                    ),
                    None,
                )
                if match:
                    rules.remove(match)
                else:
                    code = 2
                    break
            else:
                raise RuntimeError(f"unexpected ip batch line: {raw_line}")
    elif ip_args[:3] in (["-4", "rule", "add"], ["-4", "rule", "del"]):
        options = dict(zip(ip_args[3::2], ip_args[4::2]))
        rules = state.setdefault("ip_rules", [])
        if ip_args[2] == "del" and "lookup" not in options:
            # Deletes the first rule matching the given selectors.
            prefix = f"{options['priority']}:"
            match = next((rule for rule in rules if rule.startswith(prefix)
                          and f" iif {options['iif']} " in rule), None)
            if match:
                rules.remove(match)
            else:
                code = 2
        else:
            source = options.get("from", "all")
            rule = (f"{options['priority']}:\tfrom {source} iif {options['iif']} "
                    f"lookup {options['lookup']}")
            if ip_args[2] == "add":
                rules.append(rule)
            elif rule in rules:
                rules.remove(rule)
            else:
                code = 2
    elif ip_args[:3] == ["-4", "route", "replace"]:
        table = ip_args[ip_args.index("table") + 1]
        route = " ".join(ip_args[3:ip_args.index("table")])
        routes = state.setdefault("ip_routes", {}).setdefault(table, [])
        if route not in routes:
            routes.append(route)
    elif ip_args[:3] == ["-4", "route", "flush"]:
        state.setdefault("ip_routes", {}).pop(ip_args[ip_args.index("table") + 1], None)
elif name == "nft":
    if args == ["-v"]:
        print(state.get("nft_version", "nftables v1.0.9 (Old Doc Yak #3)"))
    elif args[0] == "list" and state.get("fail_nft_list"):
        code = 2
    elif args == ["list", "tables"]:
        tables = state.get("nft_tables")
        if tables is None:
            tables = {"ip porta": state["nft_table"]} if state.get("nft_table") else {}
        for table in tables:
            print("table " + table)
    elif args[:2] == ["list", "table"]:
        table = " ".join(args[2:4])
        tables = state.get("nft_tables")
        if tables is None:
            code = 0 if table == "ip porta" and state.get("nft_table") else 1
        else:
            code = 0 if tables.get(table) else 1
            if code == 0:
                print(tables[table])
    elif args == ["-f", "-"]:
        with unlocked_state():
            transaction = sys.stdin.read()
        state["nft_transaction"] = transaction
        if state.get("fail_nft"):
            code = 1
        else:
            tables = dict(state.get("nft_tables", {}))
            if not tables and state.get("nft_table"):
                tables["ip porta"] = state["nft_table"]
            for table in ("ip porta", "ip6 porta", "inet porta_guard"):
                if f"delete table {table}" in transaction:
                    tables.pop(table, None)
                if f"table {table} {{" in transaction:
                    tables[table] = transaction
            state["nft_tables"] = tables
            state["nft_table"] = transaction if tables else ""
    elif args[:2] == ["delete", "table"]:
        if state.get("fail_nft"):
            code = 1
        else:
            table = " ".join(args[2:4])
            tables = dict(state.get("nft_tables", {}))
            tables.pop(table, None)
            state["nft_tables"] = tables
            state["nft_table"] = "" if not tables else state.get("nft_table", "")
    else:
        raise RuntimeError(f"nontransactional nft invocation: {args}")
elif name in ("iptables", "ip6tables"):
    # ip6tables keeps its own rules and Docker chain state.
    family = "" if name == "iptables" else "6"
    args = [arg for arg in args if arg != "-w"]
    operation = args[0]
    if operation == "-S":
        if state.get("fail_iptables_list"):
            code = 2
        elif len(args) == 1:
            print("-P FORWARD ACCEPT")
            if state.get("docker" + family):
                print("-N DOCKER-USER")
        else:
            code = 0 if state.get("docker" + family) else 1
    else:
        rules = state.setdefault(name + "_rules", [])
        rule = args[2:] if operation != "-I" else args[3:]
        if operation == "-C":
            code = 2 if state.get("fail_iptables_check") else (0 if rule in rules else 1)
        elif operation == "-I":
            if state.get("fail_iptables_insert") == args[2]:
                code = 2
            else:
                rules.append(rule)
        elif operation == "-D":
            rules.remove(rule)
        else:
            raise RuntimeError(f"unexpected iptables operation: {args}")
elif name == "openssl":
    if args[:2] == ["rand", "-hex"]:
        print("a" * 64)
    elif args[:2] == ["rand", "-base64"]:
        print("bW9jay1tYW5pZmVzdC1zZWNyZXQtMTIzNDU2Nzg=")
    elif args and args[0] == "genpkey":
        out_path = safe(args[args.index("-out") + 1])
        out_path.write_text("-----BEGIN PRIVATE KEY-----\ngenerated-mock-p256\n-----END PRIVATE KEY-----\n")
    elif "-checkhost" in args:
        pass
    elif args and args[0] == "x509" and "-fingerprint" in args:
        print("sha256 Fingerprint=763e9e1dd32d2f6538149d7b86809af698d1f96c9e29b4e30ec35fc1a8969bd8")
    elif args and args[0] == "x509" and "-pubkey" in args and "-inform" in args:
        print("mock release public key")
    elif args and args[0] == "dgst":
        code = 1 if state.get("fail_release_signature") else 0
    else:
        path = safe(args[args.index("-in") + 1])
        if state.get("slow_openssl"):
            time.sleep(0.1)
        print(path.read_text().strip().split(":")[-1])
elif name == "curl":
    url = next(arg for arg in args if arg.startswith(("http://", "https://")))
    if "--write-out" in args:
        if state.get("fail_health"):
            code = 22
        else:
            output_format = args[args.index("--write-out") + 1]
            output = output_format.replace(
                "%{http_code}", state.get("public_status", "200")
            ).replace(
                "%{content_type}",
                state.get("public_content_type", "text/html; charset=utf-8"),
            )
            print(output, end="")
    elif "--output" in args:
        output = safe(args[args.index("--output") + 1])
        asset = "release.json" if "/releases/" in url else url.rsplit("/", 1)[1]
        if asset == state.get("fail_download"):
            code = 22
        else:
            shutil.copyfile(root / "release" / asset, output)
    elif url.startswith("https://"):
        if state.get("fail_health"):
            code = 22
        else:
            print("<title>Porta</title>")
    elif url.startswith("http://") and state.get("fail_ready"):
        code = 22
elif name == "gh":
    if args[:2] == ["release", "view"]:
        if "release_draft" not in state:
            code = 1
        else:
            print("true" if state["release_draft"] else "false")
    elif args[:2] == ["release", "create"]:
        state["release_draft"] = "--draft" in args
    elif args[:2] == ["release", "upload"]:
        code = 1 if state.get("fail_upload") else 0
        if not code:
            state["assets_uploaded"] = True
    elif args[:2] == ["release", "edit"]:
        if not state.get("assets_uploaded"):
            raise RuntimeError("publishing before assets were uploaded")
        state["release_draft"] = False
    else:
        raise RuntimeError(f"unexpected gh invocation: {args}")
elif name == "ss":
    if state.get("active", {}).get("porta.service") and "sport = :80" not in args:
        print('LISTEN users:(("porta-server",pid=123,fd=1))')
elif name == "make":
    binary = safe(Path.cwd() / "bin/porta-server")
    binary.parent.mkdir(exist_ok=True)
    binary.write_text("#!/bin/sh\nprintf 'client-downloads\\nlanding-template-dir\\ntrust-proxy-headers\\n  --trusted-proxy <CIDR_OR_CLOUDFLARE>\\n  --tls-sni <DOMAIN_OR_WILDCARD>\\n  --allow-any-sni\\n  --upstream [<UPSTREAM>]\\n  --upstream-tls-sni <HOSTNAME>\\n  --upstream-ws-path <PATH>\\n  --upstream-backup <URL>\\n  --upstream-doh <URL_OR_AUTO>\\n  --upstream-manifest <URL_OR_DNS>\\n  --max-monthly-bytes <BYTES>\\n  --max-egress-mbps <MBPS>\\n  --public-origin <HTTPS_ORIGIN>\\n  --camouflage-upstream <URL>\\n  --disable-public-portal\\n  --ws-path <PATH>\\n  --manifest-path <PATH>\\n  --manifest-export-path <PATH>\\n  --dns-china-upstream <AUTO_OR_ADDRESS>\\n  --exclude-route <CIDR>\\n  --bypass-china\\n  --profile-inline-manifest\\n  --profile-bypass-china\\n  --profile-exclude-route <CIDR>\\n  --profile-ws-path <PATH>\\n  --profile-tls-sni <HOSTNAME>\\n  --profile-thumbprint <HEX>\\n  --profile-evasion <MODE>\\n  --profile-tls-ech <MODE>\\n  --profile-ech-config <BASE64>\\n  --federation-backup <URL>\\n  --federation-dial <SPEC>\\n'\n")
    binary.chmod(0o755)
elif name == "mv":
    source, destination = map(safe_link, args[-2:])
    if (
        state.get("fail_key_move")
        and (source.name in ("server.key.new", ".server.key.new", ".current.new")
             or (source.name == "server.key" and source.parent.name.startswith(".sync.")))
    ):
        state["fail_key_move"] = False
        code = 1
    else:
        os.replace(source, destination)
elif name == "git":
    if args[0] == "rev-parse":
        if state.get("missing_revision"):
            code = 128
        elif args[-1] == "HEAD":
            print(state.get("head_commit", "b" * 40))
        elif args[-1].startswith("refs/tags/"):
            tag = args[-1].removeprefix("refs/tags/").removesuffix("^{commit}")
            print(state.get("tag_commits", {}).get(tag, "c" * 40))
        else:
            print("a" * 40)
    elif args[0] == "cat-file":
        code = 1 if state.get("missing_previous_file") else 0
    elif args[0] == "show":
        print(state.get("previous_version", "0.1.3"))
    elif args[:2] == ["tag", "--list"]:
        print("\n".join(state.get("release_tags", [])))
    elif args[:2] == ["show-ref", "--verify"]:
        code = 0 if state.get("release_tag_exists") else 1
    elif args[0] == "tag":
        state["release_tag_exists"] = True
    elif args[0] == "push":
        pass
    else:
        raise RuntimeError(f"unexpected git invocation: {args}")
elif name == "adb":
    if args == ["shell", "dumpsys", "connectivity"]:
        print("TRANSPORT_VPN")
    elif args == ["shell", "dumpsys", "activity", "services",
                  "dev.porta.android/.TunnelService"]:
        if state.get("porta_service", True):
            print("ServiceRecord{porta dev.porta.android/.TunnelService}")
elif name == "getent":
    if args[0] == "group":
        code = 0 if args[1] in state.get("groups", []) else 2
    elif args[0] != "passwd":
        raise RuntimeError(f"unexpected getent invocation: {args}")
    elif args[1] == "porta":
        code = 0 if args[1] in state.get("users", []) else 2
    else:
        code = subprocess.run(["/usr/bin/getent", *args], check=False).returncode
elif name == "useradd":
    if "--system" not in args or args[-1] in state.get("users", []):
        raise RuntimeError(f"unexpected useradd invocation: {args}")
    state.setdefault("users", []).append(args[-1])
elif name == "groupadd":
    if "--system" not in args or args[-1] in state.get("groups", []):
        raise RuntimeError(f"unexpected groupadd invocation: {args}")
    state.setdefault("groups", []).append(args[-1])
elif name == "usermod":
    if args[:3] != ["--append", "--groups", args[2]] or args[2] not in state.get("groups", []):
        raise RuntimeError(f"unexpected usermod invocation: {args}")
    state.setdefault("members", []).append([args[2], args[3]])
elif name == "systemd-tmpfiles":
    if args[0] != "--create":
        raise RuntimeError(f"unexpected systemd-tmpfiles invocation: {args}")
    safe(args[1])
elif name in ("chown", "chgrp"):
    owner, *paths = [arg for arg in args if not arg.startswith("-")]
    for path in paths:
        safe(path)
    state.setdefault("ownership", []).append([name, owner, *map(str, paths)])
elif name == "sleep":
    code = 1 if state.get("fail_sleep") else 0
elif name == "uname":
    print("x86_64")
elif name in ("sudo", "unshare"):
    if name == "sudo":
        if args[0] != "-n":
            raise RuntimeError(f"unexpected sudo invocation: {args}")
        command = args[1:]
    else:
        if args[:2] != ["--net", "--"]:
            raise RuntimeError(f"unexpected unshare invocation: {args}")
        command = args[2:]
    with unlocked_state():
        code = subprocess.run(command, check=False).returncode
else:
    raise RuntimeError(f"unexpected mocked command: {name}")

save()
state_lock.close()
sys.exit(code)
