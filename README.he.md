# LocalAIArbiter

LocalAIArbiter הוא מתאם מקומי ל־Windows שמונע מסוכני AI ויישומים שונים להתנגש על GPU, זיכרון ומשאבי הרצה מוגבלים. כל בקשה נכנסת לתור FIFO מתמשך, מקבלת כרטיס קבוע, ורק worker אחד מחזיק בסמכות ההרצה בכל רגע. המשאב משתחרר רק לאחר שעץ התהליכים הוכח כריק.

גרסה `0.1.0` היא גרסת אלפא בקוד מקור. היא מיועדת ל־Windows 11 ול־Python 3.11 ומעלה. המאגר הציבורי מתחיל עם קטלוג ריק ואינו כולל מודלים, נתיבים, אישורים, סודות או היסטוריית עבודה מן המחשב של המפתח.

המערכת מספקת תור SQLite, מגבלות לפי לקוח, מזהי בקשה idempotent, ביטול מפורש, אישור בעלים ידני או אוטומטי, בדיקת מעטפת משאבים, Worker בתוך Windows Job Object, ו־API מקומי נפרד ללקוחות ולבעלים. היא אינה מורידה מודלים, אינה מחליטה אם תוצאות המודל טובות ואינה מנהלת את קובצי הקלט או הפלט של המוצר הצרכני.

התקנה מקומית בסיסית:

```powershell
py -3.13 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -e .
.\.venv\Scripts\local-ai-arbiter.exe init
.\.venv\Scripts\local-ai-arbiter.exe model add .\examples\echo_model.json
.\.venv\Scripts\local-ai-arbiter.exe client add demo-client --display-name "Demo client" --model echo-model --operation echo
.\.venv\Scripts\local-ai-arbiter.exe serve
```

פקודת הלקוח יוצרת קובץ credential מוגן ומחזירה את הנתיב אליו, בלי להדפיס את ה־token. ברירת המחדל היא אישור ידני. אפשר לראות ולאשר בקשה ממתינה באמצעות:

```powershell
.\.venv\Scripts\local-ai-arbiter.exe owner status
.\.venv\Scripts\local-ai-arbiter.exe owner approve <ticket>
```

החיבור מתוך יישום מתבצע באמצעות `Client.connect(credential_ref, credential_resolver=...)`. פרוטוקול הבקשות הוא `client-queue/1`, ומצב הקבלה הציבורי היחיד הוא `queue`. timeout של הלקוח אינו מבטל את הבקשה ואינו יוצר בקשה חדשה.

התחילו ב־[מדריך ההפעלה](docs/QUICKSTART.md). מסמכים נוספים מתארים את [הארכיטקטורה](docs/ARCHITECTURE.md), [התצורה ורישום ה־worker](docs/CONFIGURATION.md), [הפרוטוקול](docs/PROTOCOL.md), [מודל האבטחה](docs/SECURITY.md) ו־[שערי השחרור](docs/RELEASING.md).

הפרויקט מפורסם ללא התחייבות לתמיכה, זמני תגובה או תחזוקה. רישיון הקוד הוא Apache License 2.0.

מאגר המקור: https://github.com/bicarbonated/local-ai-arbiter
