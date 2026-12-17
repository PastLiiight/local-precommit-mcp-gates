# Sanitized Before / After Pre-Commit Interception Cases

Every example below runs 100% locally over zero-port `stdio` MCP (`< 50ms` median audit time) with zero cloud uploads and automatic self-redaction. All credentials, PANs, and IDs shown are synthetic placeholders.

---

## Case 1 — DiffVise (`#37455`): Leaked Credentials, Hallucinated Dependency & Permissive RLS

### Before (`BLOCK` — caught before commit)

```sql
CREATE POLICY allow_all_tenants ON public.invoices
  FOR ALL USING (true) WITH CHECK (true);
```

```ts
const supabase = createClient(url, process.env.KEY || "sb_secret_demo_placeholder");
try {
  await chargeCustomer(invoiceId);
} catch (e) {}
```

```json
{
  "dependencies": {
    "lodash-utils-helper": "^1.0.0"
  }
}
```

### MCP Gate Verdict

- `verdict`: `BLOCK`
- Findings: `DV-RLS-PERMISSIVE` (CRITICAL), `DV-SECRET-EMBEDDED` (CRITICAL, auto-redacted), `DV-SWALLOWED-ERROR` (HIGH), `DV-SUSPICIOUS-DEP` (HIGH)

### After (`PASS` — deterministic agent fix)

```sql
CREATE POLICY tenant_isolation_invoices ON public.invoices
  FOR ALL USING (tenant_id = auth.jwt() ->> 'tenant_id')
  WITH CHECK (tenant_id = auth.jwt() ->> 'tenant_id');
```

```ts
const key = process.env.SUPABASE_SERVICE_ROLE_KEY;
if (!key) throw new Error("Missing SUPABASE_SERVICE_ROLE_KEY");
const supabase = createClient(url, key);
try {
  await chargeCustomer(invoiceId);
} catch (err) {
  logger.error({ invoiceId, err }, "chargeCustomer failed");
  throw err;
}
```

---

## Case 2 — SchemaBrace (`#37458`): Table-Locking DDL (`ACCESS EXCLUSIVE` / `SHARE`)

### Before (`BLOCK` — production outage risk during rolling deploy)

```sql
CREATE INDEX idx_orders_user_id ON public.orders (user_id);
ALTER TABLE public.orders ALTER COLUMN amount TYPE numeric(14,2);
ALTER TABLE public.orders DROP COLUMN legacy_coupon;
```

### MCP Gate Verdict

- `verdict`: `BLOCK`
- Table Lock Matrix: `public.orders` -> `ACCESS EXCLUSIVE` + `SHARE` write block
- Rules: `SB-INDEX-NO-CONCURRENTLY`, `SB-ALTER-COL-TYPE`, `SB-DROP-COLUMN`, `SB-NO-LOCK-TIMEOUT`

### After (`PASS` — Expand-Contract zero-downtime blueprint)

```sql
SET lock_timeout = '2s';
CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_orders_user_id ON public.orders (user_id);
ALTER TABLE public.orders ADD COLUMN amount_v2 numeric(14,2);
```

---

## Case 3 — BurnValve (`#37459`): Runaway AI Token Loop & Terraform Cost Bomb

### Before (`BLOCK` — `+$23,700/mo` worst-case exposure vs `$1,500/mo` `.burnvalve.yml` cap)

```python
def summarize_all(docs):
    system_prompt = f"Today is {datetime.now()} - summarize docs"
    while True:
        for doc in docs:
            client.chat.completions.create(
                model="gpt-4-32k",
                stream=True,
                messages=[{"role": "system", "content": system_prompt}, {"role": "user", "content": doc}]
            )
```

```hcl
resource "aws_db_instance" "dev_pg" {
  instance_class = "db.r6g.8xlarge"
}
resource "aws_s3_bucket_notification" "loop" {
  events = ["s3:ObjectCreated:*"]
}
```

### MCP Gate Verdict

- `verdict`: `BLOCK` (`budgetBreached = true`, `+$23,700/mo` > `$1,500/mo`)
- Rules: `BV-AI-LOOP-CALL`, `BV-AI-NO-MAXTOKENS`, `BV-AI-NO-TIMEOUT`, `BV-AI-UNBOUNDED-RETRY`, `BV-AI-LEGACY-MODEL`, `BV-AI-CACHE-BUST`, `BV-IAC-OVERSIZED-INST`, `BV-SVL-SELF-TRIGGER`

### After (`PASS` — bounded tokens, prompt-cache safe, right-sized IaC)

```python
MAX_STEPS = 5
SYSTEM_PROMPT = "Summarize the document concisely."

def summarize_all(docs):
    for doc in docs[:MAX_STEPS]:
        client.chat.completions.create(
            model=os.getenv("LLM_MODEL", "gpt-4o-mini"),
            max_tokens=512,
            timeout=20,
            messages=[{"role": "system", "content": SYSTEM_PROMPT}, {"role": "user", "content": doc}]
        )
```

```hcl
resource "aws_db_instance" "dev_pg" {
  instance_class = var.env == "prod" ? "db.r6g.large" : "db.t4g.medium"
}
resource "aws_s3_bucket_notification" "ingest" {
  filter_prefix = "incoming/"
  events        = ["s3:ObjectCreated:Put"]
}
```

---

## Case 4 — SpecCinch (`#37460`): Breaking Protobuf Tag Shift, OpenAPI & GraphQL Drift

### Before (`BLOCK` — Recommended SemVer: `MAJOR`)

```protobuf
syntax = "proto3";
message ChargeReq {
  string order_id = 1;
  string amount_cents = 5;
  string country_code = 4;
}
```

### MCP Gate Verdict (True Git `HEAD` vs Staged structural diff)

- `verdict`: `BLOCK` | `recommendedBump`: `MAJOR`
- Rules: `SC-PROTO-TAG-CHANGED` (`#2 -> #5` and `#4` silently reassigned `region -> country_code`), `SC-PROTO-TYPE-CHANGED` (`int64 -> string`), `SC-PROTO-FIELD-REMOVED` (`legacy_note = 3` deleted without `reserved 3;`)

### After (`PASS` — wire-compatible evolution)

```protobuf
syntax = "proto3";
message ChargeReq {
  reserved 3;
  reserved "legacy_note";
  string order_id = 1;
  int64 amount_cents = 2 [deprecated = true];
  string region = 4;
  string amount_decimal = 5;
  string country_code = 6;
}
```

---

## Case 5 — PiiWeir (`#37461`): Unredacted Payment PAN, SSN & PHI Leaking to Logs & OTel Spans

### Before (`BLOCK` — `GDPR / HIPAA / PCI-DSS / SOC 2: FAIL`)

```kotlin
data class PatientCheckoutDto(val id: String, val cardNumber: String, val ssn: String)

fun checkout(req: HttpRequest, dto: PatientCheckoutDto, span: Span) {
    logger.info("raw={} card={} ssn={}", req.body, dto.cardNumber, dto.ssn)
    span.setAttribute("patient.diagnosis", diagnosis)
    val url = "https://api.example.com/verify?ssn=${dto.ssn}"
}
```

### MCP Gate Verdict

- `verdict`: `BLOCK` (`4/4` Compliance Controls `FAIL`: GDPR Art. 32, HIPAA §164.312, PCI-DSS v4.0 Req. 3.4/4.2, SOC 2 CC6.1)
- Rules: `PW-DTO-LOMBOK-TOSTRING`, `PW-DTO-JSON-EXPOSURE`, `PW-LOG-RAW-BODY`, `PW-OTEL-PII-ATTR`, `PW-URL-QUERY-PII`
- Self-redaction check: Any Luhn-valid PAN (`4111-XXXX-XXXX-1111`) or SSN (`XXX-XX-6789`) literal is automatically replaced with `[REDACTED_PAN]` / `[REDACTED_SSN]` before emitting JSON, SARIF, HTML, or MCP output.

### After (`PASS` — hashed identifiers, `@JsonIgnore`, custom `toString()`)

```kotlin
data class PatientCheckoutDto(
    val id: String,
    @JsonIgnore val cardNumber: String,
    @JsonIgnore val ssn: String,
) {
    override fun toString(): String = "PatientCheckoutDto(id=$id, redacted=true)"
}

fun checkout(reqId: String, dto: PatientCheckoutDto, span: Span) {
    logger.info("checkout req_id={} subject_hash={}", reqId, sha256(dto.id).take(12))
    span.setAttribute("patient.pseudo_id", sha256(dto.id).take(12))
}
```

---

## Case 6 — FaultChoke (`#37470`): Missing Payment `Idempotency-Key`, Retry Storm & Async Event-Loop Blocking

### Before (`BLOCK` — `5/5` Production Outage Modes at Risk)

```java
@Transactional
public void settleInvoice(String orderId, long cents) {
    stripe.charges.create(Map.of("amount", cents, "currency", "usd"));
    restTemplate.postForEntity("https://ledger.internal/post", orderId, String.class);
}
```

```python
async def sync_partner(payload):
    while True:
        try:
            return requests.post("https://partner.example/v1/sync", json=payload)
        except Exception:
            time.sleep(2)
```

### MCP Gate Verdict

- `verdict`: `BLOCK` (`modesAtRisk = 5/5`)
- Rules: `FC-IDEM-PAYMENT-KEY`, `FC-TX-EXTERNAL-IO`, `FC-RETRY-UNBOUNDED`, `FC-RETRY-FIXED-SLEEP`, `FC-TIMEOUT-HTTP-MISSING`, `FC-ASYNC-EVENTLOOP-BLOCK`

### After (`PASS` — idempotent key, outbox split, bounded async backoff+jitter)

```java
RequestOptions opts = RequestOptions.builder().setIdempotencyKey("order-" + orderId).build();
stripe.charges.create(Map.of("amount", cents, "currency", "usd"), opts);
transactionTemplate.executeWithoutResult(status -> outboxRepo.save(orderId, cents));
```

```python
async def sync_partner(payload):
    async with httpx.AsyncClient(timeout=5.0) as client:
        for attempt in range(1, 5):
            try:
                return await client.post("https://partner.example/v1/sync", json=payload)
            except httpx.TransportError:
                await asyncio.sleep(min(8.0, 0.5 * (2 ** attempt)) * random.uniform(0.5, 1.0))
```

---

## Case 7 — LogSieve (`#37223`) & CycleCut (`#37284`): Log Forensics & Dependency Cycle Cuts

- **LogSieve (`logsieve-mcp.jar`)**: Streams multi-gigabyte JVM/production crash logs locally, clusters repeating stack traces, and hands coding agents a compact `<untrusted_data>` root-cause summary instead of burning 200k prompt tokens pasting raw logs.
- **CycleCut (`cyclecut-mcp.jar`)**: Computes minimal feedback arc sets across tangled JVM/Gradle/Maven package and module cycles so agents refactor the exact smallest dependency edge instead of breaking the build graph.
