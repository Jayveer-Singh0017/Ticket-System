# Ticket System API

Small Go backend for the intern ticket-system assignment.

## What it does

- Register users
- Login with JWT
- Create tickets
- List only the logged-in user’s tickets
- Fetch only the logged-in user’s ticket by ID
- Update ticket status with strict ownership checks

## Tech

- Go 1.22
- JWT auth
- In-memory storage
- Docker

## API

### Public

- `GET /health`
- `POST /auth/register`
- `POST /auth/login`

### Protected

Requires `Authorization: Bearer <token>`.

- `POST /tickets`
- `GET /tickets`
- `GET /tickets/{id}`
- `PATCH /tickets/{id}/status`

### Ticket status flow

- `open -> in_progress -> closed`
- A closed ticket cannot be reopened

## Request Examples

### Register

```bash
curl -X POST http://localhost:8080/auth/register \
  -H "Content-Type: application/json" \
  -d '{"username":"alice","password":"secret123"}'
```

### Login

```bash
curl -X POST http://localhost:8080/auth/login \
  -H "Content-Type: application/json" \
  -d '{"username":"alice","password":"secret123"}'
```

### Create ticket

```bash
curl -X POST http://localhost:8080/tickets \
  -H "Authorization: Bearer <token>" \
  -H "Content-Type: application/json" \
  -d '{"title":"Login issue","description":"Cannot sign in"}'
```

### Update status

```bash
curl -X PATCH http://localhost:8080/tickets/T1/status \
  -H "Authorization: Bearer <token>" \
  -H "Content-Type: application/json" \
  -d '{"status":"in_progress"}'
```

## Local Run

```bash
go run main.go
```

Health check:

```bash
curl http://localhost:8080/health
```

Expected response:

```json
{"status":"ok"}
```

## Docker

Build:

```bash
docker build -t ticket-system .
```

Run:

```bash
docker run -p 8080:8080 ticket-system
```

Smoke test:

```bash
curl http://localhost:8080/health
```

## Environment

The service supports these environment variables:

- `PORT` - defaults to `8080`
- `JWT_SECRET` - defaults to a development secret if not set

## Assumptions

- In-memory storage is acceptable for this assignment.
- Ticket IDs are generated sequentially.
- The service only exposes the authenticated user’s own tickets.

## Deployment

Deployment URL: add your hosted URL here after pushing to a free Docker/Go host such as Render, Railway, or Fly.io.

