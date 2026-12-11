# API Examples (`curl` & Postman)

A ready-to-import Postman collection is available at [`postman_collection.json`](./postman_collection.json).

Start the server locally before running these commands:
```bash
uvicorn app.main:app --reload
```

---

## 1. Health Check (`200 OK`)
```bash
curl -s -i http://127.0.0.1:8000/health
```

## 2. Successful Registration (`201 Created`)
```bash
curl -s -i -X POST http://127.0.0.1:8000/api/v1/register \
  -H "Content-Type: application/json" \
  -d '{"full_name":"Alice Johnson","email":"alice@example.com","password":"S3cure!Pass"}'
```

## 3. Invalid Input & Extra Field (`422 Unprocessable Entity`)
```bash
curl -s -i -X POST http://127.0.0.1:8000/api/v1/register \
  -H "Content-Type: application/json" \
  -d '{"full_name":"A","email":"not-an-email","password":"weak","role":"admin"}'
```

## 4. Duplicate Email — Case-Insensitive (`409 Conflict`)
```bash
curl -s -i -X POST http://127.0.0.1:8000/api/v1/register \
  -H "Content-Type: application/json" \
  -d '{"full_name":"Alice J","email":"ALICE@example.com","password":"An0ther!Pass"}'
```

## 5. Repeat Identical Request (`201` then `409`)
Run the exact same command twice:
```bash
curl -s -i -X POST http://127.0.0.1:8000/api/v1/register \
  -H "Content-Type: application/json" \
  -d '{"full_name":"Bob Smith","email":"bob@example.com","password":"B0b!Secure9"}'
```
- **First call:** `201 Created`
- **Second call:** `409 Conflict` (`EMAIL_ALREADY_EXISTS`)
