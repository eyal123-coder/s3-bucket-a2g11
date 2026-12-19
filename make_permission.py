import json
import time
import boto3
from botocore.config import Config

MID_BUCKET = "a2g11-mid"
HTML_BUCKET = "a2g11-html"
LAB = "lab01"
MAX_SIZE = 10 * 1024 * 1024
EXPIRES = 7200


def main():
    s3 = boto3.client("s3", region_name="us-east-1", config=Config(signature_version="s3v4"))
    prefix = "incoming/" + LAB + "/"

    post = s3.generate_presigned_post(
        Bucket=MID_BUCKET,
        Key=prefix + "${filename}",
        Fields={"success_action_status": "201"},
        Conditions=[
            ["starts-with", "$key", prefix],
            ["content-length-range", 1, MAX_SIZE],
            {"success_action_status": "201"},
        ],
        ExpiresIn=EXPIRES,
    )

    permission = {
        "lab": LAB,
        "url": post["url"],
        "fields": post["fields"],
        "prefix": prefix,
        "max_size": MAX_SIZE,
        "expires": int(time.time()) + EXPIRES,
    }

    s3.put_object(
        Bucket=HTML_BUCKET,
        Key="permission.json",
        Body=json.dumps(permission).encode("utf-8"),
        ContentType="application/json",
        CacheControl="no-store",
    )
    print("permission.json updated, valid for 2 hours")


if __name__ == "__main__":
    main()
