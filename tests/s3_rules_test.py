# Tests D7-D11 from the spec: S3 itself must reject these requests.
import json, time, urllib.request, urllib.error
import boto3
from botocore.config import Config

PAGE_BUCKET = "a2g11-html"
MID = "a2g11-mid"
CLEAN = "a2g11-clean"


def http_get(url):
    try:
        with urllib.request.urlopen(url) as r:
            return r.status
    except urllib.error.HTTPError as e:
        return e.code
    except Exception as e:
        return str(e)


def post_form(url, fields, key, data):
    boundary = "----a2g11test" + str(int(time.time()))
    body = b""
    for name, value in fields.items():
        if name == "key":
            value = key
        body += ("--" + boundary + "\r\nContent-Disposition: form-data; name=\"" + name + "\"\r\n\r\n" + str(value) + "\r\n").encode()
    body += ("--" + boundary + "\r\nContent-Disposition: form-data; name=\"file\"; filename=\"test\"\r\nContent-Type: application/octet-stream\r\n\r\n").encode()
    body += data + ("\r\n--" + boundary + "--\r\n").encode()
    req = urllib.request.Request(url, data=body, headers={"Content-Type": "multipart/form-data; boundary=" + boundary})
    try:
        with urllib.request.urlopen(req) as r:
            return r.status
    except urllib.error.HTTPError as e:
        return e.code
    except Exception as e:
        return str(e)


def check(name, expected, actual):
    result = "PASS" if actual == expected else "FAIL"
    print(result, name, "- expected", expected, "got", actual)


def main():
    with urllib.request.urlopen("https://" + PAGE_BUCKET + ".s3.amazonaws.com/permission.json") as r:
        perm = json.loads(r.read())
    url = perm["url"]
    fields = perm["fields"]
    good = json.dumps({"patient_id": "999", "test_type": "CBC", "value": 5, "unit": "mg", "lab_id": "lab01"}).encode()

    print("--- upload rules (D7, D8, D9) ---")
    check("control: valid upload to incoming/lab01/", 201,
          post_form(url, fields, "incoming/lab01/" + str(int(time.time())) + "-control.json", good))
    check("D7 upload to another lab folder (lab02)", 403,
          post_form(url, fields, "incoming/lab02/attack.json", good))
    check("D7 upload straight to clean bucket", 403,
          post_form("https://" + CLEAN + ".s3.amazonaws.com/", fields, "incoming/lab01/attack.json", good))

    s3 = boto3.client("s3", region_name="us-east-1", config=Config(signature_version="s3v4"))
    prefix = "incoming/lab01/"
    old = s3.generate_presigned_post(Bucket=MID, Key=prefix + "${filename}",
        Fields={"success_action_status": "201"},
        Conditions=[["starts-with", "$key", prefix], ["content-length-range", 1, 10 * 1024 * 1024], {"success_action_status": "201"}],
        ExpiresIn=1)
    time.sleep(5)
    check("D8 upload with expired permission", 403,
          post_form(old["url"], old["fields"], prefix + "expired.json", good))

    check("D9 upload of a 20MB file", 400,
          post_form(url, fields, prefix + "big.pdf", b"0" * (20 * 1024 * 1024)))

    print("--- anonymous access (D10, D11) ---")
    check("D10 anonymous list of mid", 403, http_get("https://" + MID + ".s3.amazonaws.com/"))
    check("D10 anonymous list of clean", 403, http_get("https://" + CLEAN + ".s3.amazonaws.com/"))
    check("D10 anonymous read of a file in clean", 403,
          http_get("https://" + CLEAN + ".s3.amazonaws.com/lab01/1797709559867-architecture_diagram.pdf"))
    check("D11 upload page over HTTP", 403, http_get("http://" + PAGE_BUCKET + ".s3.amazonaws.com/upload.html"))
    check("D11 upload page over HTTPS (should work)", 200, http_get("https://" + PAGE_BUCKET + ".s3.amazonaws.com/upload.html"))


main()
