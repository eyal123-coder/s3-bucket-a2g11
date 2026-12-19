import os
import io
import csv
import json
import subprocess
import urllib.request
from datetime import datetime
from urllib.parse import urlencode, quote
import boto3
from botocore.exceptions import ClientError

MID_BUCKET = "a2g11-mid"
CLEAN_BUCKET = "a2g11-clean"
DIRTY_BUCKET = "a2g11-dirty"
PREFIX = "incoming/"
LABS = ["lab01"]
MAX_SIZE = 10 * 1024 * 1024
ALLOWED_EXT = ["pdf", "csv", "json"]
REQUIRED_FIELDS = ["patient_id", "test_type", "value", "unit", "lab_id"]
PDF_DANGEROUS = [b"/JavaScript", b"/JS", b"/Launch", b"/EmbeddedFile", b"/OpenAction"]

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
WEBHOOK_FILE = os.path.join(BASE_DIR, "webhook.url")
LOG_FILE = "/var/log/scanner.log"


class ScanError(Exception):
    pass


def now():
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")


def log(decision, key, reason):
    line = now() + " " + decision + " " + key + " " + reason
    print(line)
    try:
        with open(LOG_FILE, "a") as f:
            f.write(line + "\n")
    except OSError:
        with open(os.path.join(BASE_DIR, "scanner.log"), "a") as f:
            f.write(line + "\n")


def send_alert(text):
    if not os.path.exists(WEBHOOK_FILE):
        log("WARN", "-", "no webhook.url, alert not sent")
        return
    with open(WEBHOOK_FILE) as f:
        url = f.read().strip()
    data = json.dumps({"text": text}).encode("utf-8")
    req = urllib.request.Request(url, data=data, headers={"Content-Type": "application/json"})
    urllib.request.urlopen(req, timeout=10)


def check_folder(key):
    parts = key.split("/")
    if len(parts) != 3 or parts[1] not in LABS or parts[2] == "":
        return "C1 unknown lab folder"
    return None


def check_size(size):
    if size > MAX_SIZE:
        return "C2 file larger than 10MB"
    return None


def check_clamav(data):
    result = subprocess.run(["clamdscan", "--no-summary", "-"], input=data, capture_output=True)
    if result.returncode == 1:
        return "C5 antivirus: " + result.stdout.decode().replace("stdin:", "").strip()
    if result.returncode != 0:
        raise ScanError("clamav not available")
    return None


def get_ext(name):
    parts = name.lower().split(".")
    if len(parts) < 2:
        return ""
    return parts[-1]


def check_extension(name):
    if get_ext(name) not in ALLOWED_EXT:
        return "C3 extension not allowed"
    if name.count(".") > 1:
        return "C3 double extension"
    return None


def check_magic(name, data):
    ext = get_ext(name)
    if ext == "pdf" and not data.startswith(b"%PDF"):
        return "C4 not a real PDF"
    if ext == "json" and not data.lstrip().startswith((b"{", b"[")):
        return "C4 not a real JSON"
    if ext == "csv":
        if b"\x00" in data:
            return "C4 not a real CSV"
        try:
            data.decode("utf-8")
        except UnicodeDecodeError:
            return "C4 not a real CSV"
    return None


def check_pdf(data):
    for word in PDF_DANGEROUS:
        if word in data:
            return "C6 active PDF (" + word.decode() + ")"
    return None


def is_number(text):
    try:
        float(text)
        return True
    except ValueError:
        return False


def check_csv_injection(data):
    rows = csv.reader(io.StringIO(data.decode("utf-8-sig")))
    for row in rows:
        for cell in row:
            cell = cell.strip()
            if cell == "":
                continue
            if cell[0] in "=@":
                return "C7 CSV injection"
            if cell[0] in "+-" and not is_number(cell):
                return "C7 CSV injection"
    return None


def check_record(record):
    for field in REQUIRED_FIELDS:
        if field not in record or str(record[field]).strip() == "":
            return "C8 missing field " + field
    if not is_number(str(record["value"])):
        return "C8 value is not a number"
    value = float(record["value"])
    if value < 0 or value > 100000:
        return "C8 value out of range"
    return None


def check_structure(name, data):
    ext = get_ext(name)
    records = []
    if ext == "json":
        try:
            content = json.loads(data.decode("utf-8-sig"))
        except ValueError:
            return "C8 invalid JSON"
        if isinstance(content, dict):
            records = [content]
        elif isinstance(content, list):
            records = content
        else:
            return "C8 invalid JSON"
    elif ext == "csv":
        records = list(csv.DictReader(io.StringIO(data.decode("utf-8-sig"))))
    else:
        return None
    if len(records) == 0:
        return "C8 no records"
    for record in records:
        if not isinstance(record, dict):
            return "C8 invalid record"
        problem = check_record(record)
        if problem:
            return problem
    return None


def scan_file(key, size, data):
    name = key.split("/")[-1]
    checks = [
        lambda: check_folder(key),
        lambda: check_size(size),
        lambda: check_clamav(data),
        lambda: check_extension(name),
        lambda: check_magic(name, data),
        lambda: check_pdf(data) if get_ext(name) == "pdf" else None,
        lambda: check_csv_injection(data) if get_ext(name) == "csv" else None,
        lambda: check_structure(name, data),
    ]
    for check in checks:
        problem = check()
        if problem:
            return problem
    return None


def move_clean(s3, key, etag, lab):
    s3.copy_object(
        Bucket=CLEAN_BUCKET,
        Key=key[len(PREFIX):],
        CopySource={"Bucket": MID_BUCKET, "Key": key},
        CopySourceIfMatch=etag,
        MetadataDirective="REPLACE",
        Metadata={"scan-result": "clean", "scan-time": now(), "lab": lab},
    )
    s3.delete_object(Bucket=MID_BUCKET, Key=key)


def move_dirty(s3, key, etag, lab, reason):
    tags = urlencode({"reason": reason.split(" ")[0], "lab": lab, "time": now()}, quote_via=quote)
    s3.copy_object(
        Bucket=DIRTY_BUCKET,
        Key=key[len(PREFIX):],
        CopySource={"Bucket": MID_BUCKET, "Key": key},
        CopySourceIfMatch=etag,
        TaggingDirective="REPLACE",
        Tagging=tags,
    )
    s3.delete_object(Bucket=MID_BUCKET, Key=key)


def handle(s3, obj):
    key = obj["Key"]
    if key.endswith("/"):
        return
    parts = key.split("/")
    lab = parts[1] if len(parts) > 2 else "unknown"
    name = parts[-1]

    if obj["Size"] > MAX_SIZE:
        data = b""
        etag = obj["ETag"]
    else:
        response = s3.get_object(Bucket=MID_BUCKET, Key=key)
        data = response["Body"].read()
        etag = response["ETag"]

    problem = scan_file(key, obj["Size"], data)

    try:
        if problem is None:
            move_clean(s3, key, etag, lab)
            log("CLEAN", key, "-")
        else:
            send_alert("קובץ חשוד בודד\nקובץ: " + name + "\nמעבדה: " + lab +
                       "\nבדיקה שנכשלה: " + problem + "\nזמן: " + now())
            move_dirty(s3, key, etag, lab, problem)
            log("DIRTY", key, problem)
    except ClientError as e:
        if e.response["Error"]["Code"] == "PreconditionFailed":
            log("SKIP", key, "file changed after scan, will scan again")
        else:
            raise


def main():
    s3 = boto3.client("s3", region_name="us-east-1")
    paginator = s3.get_paginator("list_objects_v2")
    for page in paginator.paginate(Bucket=MID_BUCKET, Prefix=PREFIX):
        for obj in page.get("Contents", []):
            try:
                handle(s3, obj)
            except Exception as e:
                log("ERROR", obj["Key"], str(e) + " - file stays in mid")
                try:
                    send_alert("תקלה בסריקה\nקובץ: " + obj["Key"] + "\nהקובץ נשאר בהסגר\nזמן: " + now())
                except Exception:
                    pass


if __name__ == "__main__":
    main()
