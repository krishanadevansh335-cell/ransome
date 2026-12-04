# ARGUS Least-Privilege MySQL Setup

Run these SQL statements as a MySQL administrator (`root`) to initialize the `ransomware_detection` database and create a dedicated least-privilege `argus` user (`SELECT`, `INSERT`, `UPDATE`, `DELETE` only):

```sql
CREATE DATABASE IF NOT EXISTS ransomware_detection
  CHARACTER SET utf8mb4
  COLLATE utf8mb4_unicode_ci;

CREATE USER IF NOT EXISTS 'argus'@'localhost' IDENTIFIED BY 'CHANGE_ME_STRONG_PASSWORD';
CREATE USER IF NOT EXISTS 'argus'@'127.0.0.1' IDENTIFIED BY 'CHANGE_ME_STRONG_PASSWORD';

GRANT SELECT, INSERT, UPDATE, DELETE
  ON ransomware_detection.*
  TO 'argus'@'localhost';

GRANT SELECT, INSERT, UPDATE, DELETE
  ON ransomware_detection.*
  TO 'argus'@'127.0.0.1';

FLUSH PRIVILEGES;
```

Then apply the consolidated schema:
```powershell
mysql -h 127.0.0.1 -u root -p ransomware_detection < database\schema.sql
```

Update `.env`:
```env
MYSQL_USER=argus
MYSQL_PASSWORD=CHANGE_ME_STRONG_PASSWORD
MYSQL_DATABASE=ransomware_detection
ARGUS_REQUIRE_DB=1
ARGUS_STRICT_PERSISTENCE=1
```
