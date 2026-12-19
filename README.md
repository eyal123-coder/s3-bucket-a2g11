# s3-bucket-a2g11

מטלה 3 בקורס מחשוב ענן: אבטחת מאגר תוצאות בדיקות דם ב-Amazon S3.
קבוצה: a2g11. מגישים: אייל דראב, דניאל מנחם.

## מה המערכת עושה

מעבדות מעלות תוצאות בדיקות דם דרך דף HTML סטטי. כל קובץ נכנס קודם לאזור הסגר (mid),
נסרק, ורק אם הוא תקין הוא עובר למאגר הנקי (clean). קובץ חשוד עובר ל-dirty,
ונשלחת התראה ל-CISO בערוץ Slack.

## Buckets

| Bucket | תפקיד | גישה |
|---|---|---|
| `a2g11-html` | דף ההעלאה `upload.html` וההרשאה `permission.json` | קריאה ציבורית, HTTPS בלבד |
| `a2g11-mid` | הסגר: לכאן נכנסים הקבצים מהמעבדות | פרטי, HTTPS בלבד, העלאה רק עם הרשאה חתומה |
| `a2g11-clean` | קבצים שעברו את כל הבדיקות | פרטי, HTTPS בלבד |
| `a2g11-dirty` | קבצים חשודים | פרטי, HTTPS בלבד |

## קבצים ב-repo

| קובץ | מה הוא עושה |
|---|---|
| `upload.html` | דף ההעלאה. קורא את `permission.json` ושולח את הקבצים ישר ל-`a2g11-mid` |
| `make_permission.py` | יוצר הרשאת העלאה חתומה (Presigned POST) ל-`incoming/lab01/`, עד 10MB, תקפה שעתיים, ושומר אותה ב-`a2g11-html/permission.json` |
| `scan.py` | סורק את `a2g11-mid` ומחליט על כל קובץ: clean או dirty |
| `policies/` | Bucket policies של ארבעת ה-buckets |
| `cors.json` | CORS של `a2g11-mid`: רק POST, ורק מהדף ב-`a2g11-html` |
| `cron.txt` | שתי משימות ה-cron שרצות בשרת |
| `tests/s3_rules_test.py` | בודק ש-S3 עצמו דוחה בקשות אסורות (תרחישים D7 עד D11 באפיון) |

## איך זה עובד

1. כל שעה `make_permission.py` מחדש את ההרשאה החתומה (תקפה שעתיים, כך שתמיד יש הרשאה בתוקף).
2. איש המעבדה פותח את `https://a2g11-html.s3.amazonaws.com/upload.html` ומעלה קבצי PDF, CSV או JSON.
3. הקבצים נכנסים ל-`a2g11-mid/incoming/lab01/`.
4. כל דקה `scan.py` רץ (עם `flock`, כדי שלא ירוצו שני סורקים במקביל) וקורא כל קובץ לזיכרון, בלי לשמור לדיסק.
5. קובץ תקין: מועתק בתוך S3 ל-`a2g11-clean/lab01/` עם metadata של תוצאת הסריקה, ונמחק מ-mid.
6. קובץ חשוד: קודם נשלחת התראה ל-Slack, אחר כך הוא מועתק ל-`a2g11-dirty` עם tags (סיבה, מעבדה, זמן) ונמחק מ-mid.
7. אם יש תקלה בסריקה (למשל ClamAV לא עונה), הקובץ נשאר ב-mid ולא עובר ל-clean (Fail-Closed), ונשלחת התראה על תקלה.
8. כל החלטה נרשמת ב-`/var/log/scanner.log`.

## הבדיקות של scan.py

| קוד | בדיקה |
|---|---|
| C1 | הקובץ נמצא בתיקייה של מעבדה מוכרת |
| C2 | גודל בין 1 בית ל-10MB |
| C5 | סריקת וירוסים עם ClamAV |
| C3 | סיומת מותרת (pdf, csv, json) ואין סיומת כפולה |
| C4 | תוכן הקובץ מתאים לסיומת (בדיקת הבתים הראשונים) |
| C6 | PDF בלי JavaScript, Launch, EmbeddedFile או OpenAction |
| C7 | CSV בלי CSV Injection (תאים שמתחילים ב-`=`, `@`, `+`, `-`) |
| C8 | מבנה תקין: השדות patient_id, test_type, value, unit, lab_id, ו-value מספר בטווח סביר |

לפני ההעתקה ל-clean או ל-dirty נבדק ה-ETag, כדי לוודא שהקובץ לא הוחלף אחרי שנסרק.

## בדיקות

תרחישים D1 עד D6 נבדקים בהעלאת קבצים דרך הדף: קובץ תקין, EICAR, קובץ הרצה בשם `.pdf`,
PDF עם JavaScript, CSV Injection ו-JSON בלי שדה חובה. התוצאה נראית ב-Slack, בלוג וב-buckets.

תרחישים D7 עד D11 נבדקים עם הסקריפט:

```
python3 tests/s3_rules_test.py
```

הוא מנסה להעלות לתיקייה של מעבדה אחרת, ישר ל-clean, עם הרשאה שפג תוקפה ועם קובץ של 20MB,
וגם לקרוא מ-mid ומ-clean בלי הרשאה ולגשת לדף ב-HTTP. לכל בקשה הוא מדפיס PASS אם S3 דחה אותה.

## התקנה בשרת (Ubuntu)

```
sudo apt install -y python3-boto3 clamav clamav-daemon
aws configure
mkdir -p ~/scanner && cp scan.py make_permission.py upload.html ~/scanner/
```

הגדרות ה-buckets:

```
aws s3api put-bucket-policy --bucket a2g11-html  --policy file://policies/html-policy.json
aws s3api put-bucket-policy --bucket a2g11-mid   --policy file://policies/mid-policy.json
aws s3api put-bucket-policy --bucket a2g11-clean --policy file://policies/clean-policy.json
aws s3api put-bucket-policy --bucket a2g11-dirty --policy file://policies/dirty-policy.json
aws s3api put-bucket-cors   --bucket a2g11-mid   --cors-configuration file://cors.json
aws s3 cp upload.html s3://a2g11-html/upload.html --content-type text/html
```

Slack ו-cron:

```
nano ~/scanner/webhook.url
chmod 600 ~/scanner/webhook.url
crontab cron.txt
```

## סודות

- מפתחות AWS לא נמצאים ב-repo. הם נשמרים רק בשרת, ב-`~/.aws/credentials`, דרך `aws configure`.
- כתובת ה-Webhook של Slack נשמרת רק בשרת, ב-`~/scanner/webhook.url` עם הרשאות 600.
- `.gitignore` חוסם את `webhook.url`, `permission.json`, קבצי לוג וקבצי מפתחות.
- `permission.json` מכיל רק חתימה ומזהה מפתח, לא את המפתח הסודי.

## הבדלים מהאפיון

- אין Versioning (אין הרשאה ל-`PutBucketVersioning`). במקום זה בודקים ETag לפני העתקה.
- משתמש IAM אחד לכל הרכיבים, כי זה המשתמש שקיבלנו. לכן אי אפשר להגביל את הגישה ל-dirty רק לצוות האבטחה.
- מעבדה אחת (`lab01`).
- הכתובת של `upload.html` קבועה וניתנת לניחוש. ההגנה היא ההרשאה החתומה, שמגבילה תיקייה, גודל וזמן.
- בדיקת סוג הקובץ לפי הבתים הראשונים, במקום `python-magic`.
- השרת הוא Ubuntu במכונה וירטואלית מקומית, ולא שרת בענן.
