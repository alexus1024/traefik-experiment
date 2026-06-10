# IPFilter Middleware — Test Cases

All test cases map to `pkg/middlewares/ipfilter/ip_filter_test.go`.
Test style follows the existing Go table-driven pattern used in this repo
(see `pkg/middlewares/ipallowlist/ip_allowlist_test.go` as reference).

---

## TestNew — constructor validation

```
func TestNew(t *testing.T) {
```

| # | desc | config | expectError |
|---|------|--------|-------------|
| 1 | both lists empty | `{}` | yes — "at least one of allowList or denyList must be set" |
| 2 | allowList only, valid CIDR | `{allowList: ["10.0.0.0/8"]}` | no |
| 3 | denyList only, valid IP | `{denyList: ["192.168.1.1"]}` | no |
| 4 | both lists set, valid | `{allowList: ["10.0.0.0/8"], denyList: ["10.0.99.0/24"]}` | no |
| 5 | allowList with invalid CIDR | `{allowList: ["not-an-ip"]}` | yes — parse error |
| 6 | denyList with invalid CIDR | `{denyList: ["999.999.999.999"]}` | yes — parse error |
| 7 | invalid rejectStatusCode | `{allowList: ["10.0.0.1"], rejectStatusCode: 999}` | yes |
| 8 | valid rejectStatusCode 429 | `{allowList: ["10.0.0.1"], rejectStatusCode: 429}` | no |
| 9 | invalid defaultAction | `{allowList: ["10.0.0.1"], defaultAction: "maybe"}` | yes |
| 10 | explicit defaultAction "allow" | `{denyList: ["10.0.0.1"], defaultAction: "allow"}` | no |
| 11 | explicit defaultAction "deny" | `{allowList: ["10.0.0.1"], defaultAction: "deny"}` | no |

---

## TestIPFilter_DefaultActionInference

Verifies that when `defaultAction` is omitted, the correct action is inferred
(see spec: DefaultAction resolution table).

| # | desc | allowList | denyList | expectedDefaultAllow |
|---|------|-----------|----------|----------------------|
| 1 | allowList only → deny by default | set | empty | false |
| 2 | denyList only → allow by default | empty | set | true |
| 3 | both set → deny by default | set | set | false |

Test approach: construct the middleware, then send a request from an IP not in
either list and assert the response code (200 = allowed, 403 = denied).

---

## TestIPFilter_ServeHTTP — decision logic

Use `RemoteAddr` strategy (no headers, simplest setup) unless noted.

```
func TestIPFilter_ServeHTTP(t *testing.T) {
```

### Allow list only (defaultAction: deny)

| # | desc | allowList | remoteAddr | expectedStatus |
|---|------|-----------|------------|----------------|
| 1 | IP in allowList | ["192.168.1.0/24"] | 192.168.1.5 | 200 |
| 2 | IP not in allowList | ["192.168.1.0/24"] | 10.0.0.1 | 403 |
| 3 | exact IP match | ["10.10.10.10"] | 10.10.10.10 | 200 |
| 4 | exact IP no match | ["10.10.10.10"] | 10.10.10.11 | 403 |
| 5 | IPv6 in allowList | ["::1/128"] | ::1 | 200 |
| 6 | IPv6 not in allowList | ["::1/128"] | ::2 | 403 |

### Deny list only (defaultAction: allow)

| # | desc | denyList | remoteAddr | expectedStatus |
|---|------|----------|------------|----------------|
| 7 | IP in denyList | ["203.0.113.0/24"] | 203.0.113.5 | 403 |
| 8 | IP not in denyList | ["203.0.113.0/24"] | 10.0.0.1 | 200 |

### Both lists — deny beats allow

| # | desc | allowList | denyList | remoteAddr | expectedStatus |
|---|------|-----------|----------|------------|----------------|
| 9 | IP in both → deny wins | ["10.0.0.0/8"] | ["10.0.99.0/24"] | 10.0.99.5 | 403 |
| 10 | IP in allowList only → allow | ["10.0.0.0/8"] | ["10.0.99.0/24"] | 10.0.1.1 | 200 |
| 11 | IP in neither → defaultAction deny | ["10.0.0.0/8"] | ["10.0.99.0/24"] | 172.16.0.1 | 403 |
| 12 | IP in neither, defaultAction allow | ["10.0.0.0/8"] | ["10.0.99.0/24"], defaultAction:"allow" | 172.16.0.1 | 200 |

### Custom rejectStatusCode

| # | desc | denyList | rejectStatusCode | remoteAddr | expectedStatus |
|---|------|----------|-----------------|------------|----------------|
| 13 | custom 429 returned on deny | ["10.0.0.1"] | 429 | 10.0.0.1 | 429 |
| 14 | default 403 returned on deny | ["10.0.0.1"] | 0 (not set) | 10.0.0.1 | 403 |

### Empty clientIP (strategy returns "")

| # | desc | strategy | allowList | denyList | defaultAction | expectedStatus |
|---|------|----------|-----------|----------|---------------|----------------|
| 15 | empty IP, defaultAction deny | depth=10 (XFF too short) | ["10.0.0.1"] | — | deny | 403 |
| 16 | empty IP, defaultAction allow | depth=10 | — | ["10.0.0.1"] | allow | 200 |

---

## TestIPFilter_ServeHTTP_WithIPStrategy

Tests that the middleware correctly delegates IP extraction to `ip.Strategy`.
These tests mirror the existing strategy tests in `pkg/middlewares/ipallowlist/ip_allowlist_test.go`.

### Depth strategy (X-Forwarded-For)

Setup: `allowList: ["10.0.0.1"]`, `ipStrategy.depth: 2`

| # | X-Forwarded-For header | remoteAddr | expectedStatus |
|---|------------------------|------------|----------------|
| 1 | "10.0.0.1,11.0.0.1,12.0.0.1" | 1.2.3.4 | 200 (depth=2 picks 11.0.0.1 → not in allow… wait) |

> Note: depth 2 from right means `xffs[len-2]`. For "10.0.0.1,11.0.0.1,12.0.0.1"
> that is index 1 = "11.0.0.1". Verify against `pkg/ip/strategy.go:DepthStrategy.GetIP`.

| # | desc | XFF | depth | allowList | expectedStatus |
|---|------|-----|-------|-----------|----------------|
| 1 | depth picks allowed IP | "10.0.0.1,11.0.0.1" | 1 | ["11.0.0.1"] | 200 |
| 2 | depth picks disallowed IP | "10.0.0.1,11.0.0.1" | 2 | ["11.0.0.1"] | 403 |
| 3 | depth exceeds XFF length → empty IP → defaultAction deny | "10.0.0.1" | 5 | ["10.0.0.1"] | 403 |

### Pool/excludedIPs strategy

Setup: `allowList: ["10.0.0.1"]`, `ipStrategy.excludedIPs: ["10.0.0.2"]`

| # | desc | XFF | expectedStatus |
|---|------|-----|----------------|
| 4 | first non-excluded IP is allowed | "10.0.0.1,10.0.0.2" | 200 |
| 5 | first non-excluded IP is not allowed | "9.9.9.9,10.0.0.2" | 403 |

### IPv6 subnet strategy

Setup: `allowList: ["::0:0:0:0/64"]`, `ipStrategy.ipv6Subnet: 64`

| # | desc | remoteAddr | expectedStatus |
|---|------|------------|----------------|
| 6 | IPv6 collapsed to subnet prefix → matches | "::abcd:1111:2222:3333" | 200 |
| 7 | IPv4 unchanged — not in allow range | "1.2.3.4" | 403 |

---

## TestIPFilter_LogsAndTracing

Verify that the middleware:

1. Emits a debug log line containing `clientIP` on every decision.
2. Calls `observability.SetStatusErrorf` on deny (not on allow).

These are behavioral contracts, not pure unit tests. Use a log-capture helper
similar to what other middleware tests use. If the observability call is hard to
assert directly, a comment marking the expected call site in the implementation
is sufficient for the initial spec.

---

## Integration / builder tests

Location: `pkg/server/middleware/middlewares_test.go` (extend existing file).

| # | desc | config snippet | expected |
|---|------|----------------|---------|
| 1 | `IPFilter` field wires to correct constructor | `{ipFilter: {allowList: [...]}}` | handler is `*ipfilter.ipFilter` |
| 2 | `IPFilter` + another field → badConf error | `{ipFilter: {...}, basicAuth: {...}}` | error "multi-types middleware not supported" |
| 3 | `IPFilter` with empty lists → propagates New error | `{ipFilter: {}}` | error at chain build time |
