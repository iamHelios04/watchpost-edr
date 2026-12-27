"""Exercise offline investigation through authenticated ingestion and both finding engines."""
import argparse
import hashlib
from html.parser import HTMLParser
import json
import os
from pathlib import Path
import secrets
import shutil
import ssl
import subprocess
import tempfile
import uuid

from layer3_snapshot import BINARY, certificate, example_events
from layer4_snapshot import ingest, sample


class ReportParser(HTMLParser):
    def __init__(self):
        super().__init__()
        self.ids = set()
        self.links = []
        self.original = []
        self.in_pre = False

    def handle_starttag(self, tag, attrs):
        attrs = dict(attrs)
        if tag in {"script", "iframe", "img", "object", "form"} or "src" in attrs:
            raise ValueError("unexpected active content")
        if "id" in attrs:
            assert attrs["id"] not in self.ids
            self.ids.add(attrs["id"])
        if tag == "a":
            self.links.append(attrs["href"])
        if tag == "pre":
            self.in_pre = True
            self.original.append("")

    def handle_endtag(self, tag):
        if tag == "pre":
            self.in_pre = False

    def handle_data(self, data):
        if self.in_pre:
            self.original[-1] += data


def run(d, example=None):
    launch, connect = example_events()
    tenant, endpoint = str(uuid.uuid4()), launch["host"]["endpoint_id"]
    key = d / "key"
    key.write_bytes(secrets.token_bytes(32))
    server, skey = certificate(d, "server", "subjectAltName=IP:127.0.0.1")
    client, ckey = certificate(d, "client", "extendedKeyUsage=clientAuth")
    ctx = ssl.create_default_context(cafile=str(server))
    ctx.load_cert_chain(client, ckey)
    registry = d / "registry.json"
    pin = hashlib.sha256(ssl.PEM_cert_to_DER_cert(client.read_text())).hexdigest()
    registry.write_text(json.dumps([dict(tenant_id=tenant, endpoint_id=endpoint, client_sha256=[pin])]))
    config = ctx, registry, server, skey, client, key
    base, state, audit = d / "reference", d / "current", d / "audit"
    audit.mkdir(mode=0o700)
    common = [BINARY, "-endpoint-id", endpoint, "-storage-key", key]
    history = [sample(launch, day*100+i, day, i, "/usr/bin/usual")
               for day in (1, 2, 3) for i in range(8)]
    ingest(base, tenant, endpoint, config, history)
    approved = json.loads(subprocess.check_output(common+["-behavior-tenant", tenant, "-state", base]))
    shutil.copytree(base,state)
    parent = sample(launch, 700, 4, 1, "/usr/bin/launcher")
    parent["process"].update(pid=31, entity_id="b"*64)
    exe = sample(launch, 701, 4, 2, "/tmp/<fixture>")
    exe["process"].update(ppid=31,parent_entity_id="b"*64)
    del exe["field_status"]["process.ppid"], exe["field_status"]["process.parent_entity_id"]
    file = sample(connect, 702, 4, 3, "192.0.2.8")
    del file["network"]
    file.update(category="file", type="file.open", action="open", source="linux.vfs.do_filp_open",
                file={"inode":"333", "device_major":8,"device_minor":1,"access":"read"})
    net = sample(connect, 703, 4, 4, "192.0.2.14")
    ingest(state, tenant, endpoint, config, [net, exe, parent, file])
    before = {p.name:hashlib.sha256(p.read_bytes()).digest() for p in (state/tenant/endpoint).iterdir()}
    args = common+["-state",state,"-detect-tenant",tenant]
    findings = json.loads(subprocess.check_output(args))["findings"]
    fid = next(f["finding_id"] for f in findings if f["rule"]["id"]=="WP-LNX-004")
    opts = ["-investigation-audit",audit,"-open-finding",fid]
    c = json.loads(subprocess.check_output(args+opts+["-case-format","json"]))
    assert [r["event_id"] for r in c["timeline"]] == [e["event_id"] for e in (parent,exe,file,net)]
    assert [r["included_as"] for r in c["timeline"]]==["ancestry evidence","finding evidence","same process context","trigger"]
    assert c["capture_continuity"]=="unknown" and c["trigger_ancestry"]["stop"]=="parent_unavailable"
    html = subprocess.check_output(args+opts).decode()
    parser = ReportParser()
    parser.feed(html)
    assert all(link.startswith("#") and link[1:] in parser.ids for link in parser.links)
    assert parser.original==[r["original_json_line"] for r in c["timeline"]]
    for row in c["timeline"]:
        assert hashlib.sha256(row["original_json_line"].encode()).hexdigest()==row["sha256"]
    bargs = common+["-state",state,"-behavior-tenant",tenant,"-baseline-state",base,
                    "-baseline-sha256",approved["dataset_sha256"]]
    report = json.loads(subprocess.check_output(bargs))
    behavior_id = next(f["finding_id"] for f in report["behavior_findings"] if f["trigger_event_id"]==exe["event_id"])
    bc = json.loads(subprocess.check_output(bargs+["-open-finding",behavior_id,"-investigation-audit",audit,"-case-format","json"]))
    assert bc["finding"]["layer"]==4 and bc["baseline"]==approved
    for invalid in (args+["-open-finding","0"*64,"-investigation-audit",audit],
                    common+["-state",state,"-detect-tenant",str(uuid.uuid4())]+opts,
                    args+["-open-finding",fid,"-investigation-audit",state/tenant/endpoint]):
        fail = subprocess.run(invalid,capture_output=True)
        assert fail.returncode and not fail.stdout
    audits = [[json.loads(line) for line in p.read_text().splitlines()] for p in audit.iterdir()]
    assert sorted(a[-1]["phase"] for a in audits)==["exported"]*3+["failed"]*2
    assert all(a[0]["phase"]=="started" for a in audits)
    assert any(a[-1].get("export_sha256")==hashlib.sha256(html.encode()).hexdigest() for a in audits)
    assert before=={p.name:hashlib.sha256(p.read_bytes()).digest() for p in (state/tenant/endpoint).iterdir()}
    if example is not None:
        with example.open("xb") as dest:
            dest.write(html.encode())
    print("PASS: Layer 3 and 4 case export, four linked timeline records, ancestry, exact original bytes, safe HTML, scope denial, read-only evidence and audit receipts")
    return c


if __name__=="__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--example",type=Path,help="save the synthetic HTML case to a new file")
    args = parser.parse_args()
    os.umask(0o077)
    with tempfile.TemporaryDirectory(prefix="watchpost-layer6-") as temp:
        run(Path(temp), args.example)
