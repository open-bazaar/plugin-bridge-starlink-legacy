package tests

import (
	"encoding/json"
	"os"
	"testing"

	"github.com/yuchanns/moelua"
	"github.com/yuchanns/moelua/vm"
)

type capturedRequest struct {
	method           string
	url              string
	hasBody          bool
	connectTimeoutMS int64
	readTimeoutMS    int64
	timeoutMS        int64
	authorization    string
	contentType      string
}

type capturedAudit struct {
	eventName string
	request   string
	errKind   string
}

type mockResponse struct {
	status  int64
	body    string
	errCode string
	errMsg  string
}

func runStarlinkLua(t *testing.T, script string, respond func(cur *moelua.State, req capturedRequest, callIdx int) mockResponse) ([]capturedRequest, []capturedAudit) {
	t.Helper()

	var reqs []capturedRequest
	var audits []capturedAudit

	s := moelua.New(
		moelua.WithLibs(moelua.LibSafe|moelua.LibPackageSafe),
		moelua.WithFS(os.DirFS("..")),
	)
	defer s.Close()

	readIntField := func(tbl *moelua.Table, key string) (int64, bool) {
		v := tbl.GetString(key)
		if !v.IsNumber() {
			return 0, false
		}
		return v.ToInt()
	}

	if err := s.Preload("bcn.http", func(st *moelua.State, _ []moelua.Value) ([]moelua.Value, error) {
		mod := st.NewTable(0, 1)
		_ = mod.SetString("request", st.NewFunc1("bcn.http.request", func(cur *moelua.State, args []moelua.Value) (moelua.Value, error) {
			if len(args) < 1 {
				t.Fatal("bcn.http.request called without opts")
			}
			opts := cur.TableOf(args[0])
			if opts == nil {
				t.Fatal("bcn.http.request opts is not a table")
			}
			method, _ := cur.ToString(opts.GetString("method"))
			url, _ := cur.ToString(opts.GetString("url"))
			bodyVal := opts.GetString("body")
			connectMS, okConnect := readIntField(opts, "connect_timeout_ms")
			if !okConnect {
				t.Fatalf("missing integer connect_timeout_ms on %s %s", method, url)
			}
			readMS, okRead := readIntField(opts, "read_timeout_ms")
			if !okRead {
				t.Fatalf("missing integer read_timeout_ms on %s %s", method, url)
			}
			timeoutMS, okTimeout := readIntField(opts, "timeout_ms")
			if !okTimeout {
				t.Fatalf("missing integer timeout_ms on %s %s", method, url)
			}
			var auth, contentType string
			if hdrs := cur.TableOf(opts.GetString("headers")); hdrs != nil {
				auth, _ = cur.ToString(hdrs.GetString("Authorization"))
				contentType, _ = cur.ToString(hdrs.GetString("Content-Type"))
			}
			req := capturedRequest{
				method:           method,
				url:              url,
				hasBody:          !bodyVal.IsNil(),
				connectTimeoutMS: connectMS,
				readTimeoutMS:    readMS,
				timeoutMS:        timeoutMS,
				authorization:    auth,
				contentType:      contentType,
			}
			reqs = append(reqs, req)
			resp := respond(cur, req, len(reqs))
			if resp.errCode != "" {
				errTbl := cur.NewTable(0, 2)
				_ = errTbl.SetString("code", cur.String(resp.errCode))
				_ = errTbl.SetString("message", cur.String(resp.errMsg))
				mt := cur.NewTable(0, 1)
				_ = mt.SetString("__tostring", cur.NewFunc1("err.__tostring", func(c *moelua.State, _ []moelua.Value) (moelua.Value, error) {
					return c.String(resp.errMsg), nil
				}))
				_ = errTbl.SetMetatable(mt)
				return moelua.Nil(), &vm.LuaError{Val: errTbl.Value()}
			}
			out := cur.NewTable(0, 2)
			_ = out.SetString("status", moelua.Int(resp.status))
			_ = out.SetString("body", cur.String(resp.body))
			return out.Value(), nil
		}))
		return []moelua.Value{mod.Value()}, nil
	}); err != nil {
		t.Fatalf("preload bcn.http: %v", err)
	}

	if err := s.Preload("bcn", func(st *moelua.State, _ []moelua.Value) ([]moelua.Value, error) {
		mod := st.NewTable(0, 10)
		nullSentinel := st.NewTable(0, 0).Value()

		var goToLua func(cur *moelua.State, v any) moelua.Value
		goToLua = func(cur *moelua.State, v any) moelua.Value {
			switch x := v.(type) {
			case nil:
				return nullSentinel
			case bool:
				return moelua.Bool(x)
			case float64:
				if float64(int64(x)) == x {
					return moelua.Int(int64(x))
				}
				return moelua.Float(x)
			case string:
				return cur.String(x)
			case []any:
				tbl := cur.NewTable(len(x), 0)
				for i, item := range x {
					_ = tbl.SetInt(int64(i+1), goToLua(cur, item))
				}
				return tbl.Value()
			case map[string]any:
				tbl := cur.NewTable(0, len(x))
				for k, item := range x {
					_ = tbl.SetString(k, goToLua(cur, item))
				}
				return tbl.Value()
			default:
				return moelua.Nil()
			}
		}

		var luaToGo func(cur *moelua.State, v moelua.Value) any
		luaToGo = func(cur *moelua.State, v moelua.Value) any {
			if v.IsNil() || cur.RawEqual(v, nullSentinel) {
				return nil
			}
			if v.IsBool() {
				return v.IsTrue()
			}
			if i, ok := v.ToInt(); ok {
				return i
			}
			if f, ok := v.ToFloat(); ok {
				return f
			}
			if str, ok := cur.ToString(v); ok {
				return str
			}
			if tbl := cur.TableOf(v); tbl != nil {
				m := map[string]any{}
				_ = tbl.ForEach(func(k, val moelua.Value) error {
					ks, _ := cur.ToString(k)
					m[ks] = luaToGo(cur, val)
					return nil
				})
				return m
			}
			return nil
		}

		jsonMod := st.NewTable(0, 3)
		_ = jsonMod.SetString("null", nullSentinel)
		_ = jsonMod.SetString("decode", st.NewFunc1("bcn.json.decode", func(cur *moelua.State, args []moelua.Value) (moelua.Value, error) {
			raw, _ := cur.ToString(args[0])
			var v any
			if err := json.Unmarshal([]byte(raw), &v); err != nil {
				return moelua.Nil(), err
			}
			return goToLua(cur, v), nil
		}))
		_ = jsonMod.SetString("encode", st.NewFunc1("bcn.json.encode", func(cur *moelua.State, args []moelua.Value) (moelua.Value, error) {
			b, err := json.Marshal(luaToGo(cur, args[0]))
			if err != nil {
				return moelua.Nil(), err
			}
			return cur.String(string(b)), nil
		}))
		_ = mod.SetString("json", jsonMod.Value())

		auditMod := st.NewTable(0, 1)
		_ = auditMod.SetString("publish", st.NewFunc1("bcn.audit.publish", func(cur *moelua.State, args []moelua.Value) (moelua.Value, error) {
			evName, _ := cur.ToString(args[0])
			var reqName, errKind string
			if len(args) >= 3 {
				if payload := cur.TableOf(args[2]); payload != nil {
					reqName, _ = cur.ToString(payload.GetString("request"))
				}
			}
			if len(args) >= 5 {
				if errObj := cur.TableOf(args[4]); errObj != nil {
					errKind, _ = cur.ToString(errObj.GetString("kind"))
				}
			}
			audits = append(audits, capturedAudit{eventName: evName, request: reqName, errKind: errKind})
			return moelua.Nil(), nil
		}))
		_ = mod.SetString("audit", auditMod.Value())

		logMod := st.NewTable(0, 2)
		_ = logMod.SetString("warning", st.NewFunc1("bcn.log.warning", func(_ *moelua.State, _ []moelua.Value) (moelua.Value, error) {
			return moelua.Nil(), nil
		}))
		_ = logMod.SetString("error", st.NewFunc1("bcn.log.error", func(_ *moelua.State, _ []moelua.Value) (moelua.Value, error) {
			return moelua.Nil(), nil
		}))
		_ = mod.SetString("log", logMod.Value())

		_ = mod.SetString("monotonic_ms", st.NewFunc1("bcn.monotonic_ms", func(_ *moelua.State, _ []moelua.Value) (moelua.Value, error) {
			return moelua.Int(1000), nil
		}))
		_ = mod.SetString("now", st.NewFunc1("bcn.now", func(_ *moelua.State, _ []moelua.Value) (moelua.Value, error) {
			return moelua.Int(1796485200000), nil
		}))
		_ = mod.SetString("sleep", st.NewFunc1("bcn.sleep", func(_ *moelua.State, _ []moelua.Value) (moelua.Value, error) {
			return moelua.Nil(), nil
		}))
		_ = mod.SetString("wait", st.NewFunc1("bcn.wait", func(_ *moelua.State, _ []moelua.Value) (moelua.Value, error) {
			return moelua.Nil(), nil
		}))
		_ = mod.SetString("wakeup", st.NewFunc1("bcn.wakeup", func(_ *moelua.State, _ []moelua.Value) (moelua.Value, error) {
			return moelua.Nil(), nil
		}))
		_ = mod.SetString("fork", st.NewFunc1("bcn.fork", func(cur *moelua.State, args []moelua.Value) (moelua.Value, error) {
			if len(args) < 1 {
				return moelua.Nil(), nil
			}
			_, err := cur.Call(args[0], args[1:]...)
			return moelua.Nil(), err
		}))
		return []moelua.Value{mod.Value()}, nil
	}); err != nil {
		t.Fatalf("preload bcn: %v", err)
	}

	if err := s.Preload("adapter", func(st *moelua.State, _ []moelua.Value) ([]moelua.Value, error) {
		mod := st.NewTable(0, 2)
		_ = mod.SetString("dispatch", st.NewFunc1("adapter.dispatch", func(cur *moelua.State, _ []moelua.Value) (moelua.Value, error) {
			return cur.String(`{"kind":"result","value":true}`), nil
		}))
		_ = mod.SetString("encode_error", st.NewFunc1("adapter.encode_error", func(cur *moelua.State, _ []moelua.Value) (moelua.Value, error) {
			return cur.String(`{"kind":"error","type":"ResultTooLarge","message":"too large"}`), nil
		}))
		return []moelua.Value{mod.Value()}, nil
	}); err != nil {
		t.Fatalf("preload adapter: %v", err)
	}

	if _, err := s.DoString(script); err != nil {
		t.Fatalf("lua script failed: %v", err)
	}
	return reqs, audits
}

func stopLink(t *testing.T, cur *moelua.State) {
	t.Helper()
	stopFn := cur.GetGlobal("stop_test_link")
	if _, err := cur.Call(stopFn); err != nil {
		t.Fatalf("stop_test_link failed: %v", err)
	}
}

func assertTimeouts(t *testing.T, label string, got capturedRequest, wantConnect, wantRead, wantTimeout int64) {
	t.Helper()
	if got.connectTimeoutMS != wantConnect || got.readTimeoutMS != wantRead || got.timeoutMS != wantTimeout {
		t.Fatalf("%s timeouts = (connect=%d, read=%d, total=%d), want (connect=%d, read=%d, total=%d)",
			label, got.connectTimeoutMS, got.readTimeoutMS, got.timeoutMS, wantConnect, wantRead, wantTimeout)
	}
}

func TestOfflineLinkTimeouts(t *testing.T) {
	t.Run("listen_and_announce", func(t *testing.T) {
		reqs, audits := runStarlinkLua(t, `
			local link = require "link"
			local calls = require "calls"
			local lnk = link.new("https://example.test/starlink/v1", "tok-1")
			function stop_test_link()
				lnk:stop()
			end
			local c = calls.new(lnk, function() error("unexpected 401") end)
			c:listen()
		`, func(cur *moelua.State, req capturedRequest, callIdx int) mockResponse {
			switch callIdx {
			case 1:
				return mockResponse{
					status: 200,
					body:   `{"calls":[{"number":7,"request":{"service":"agent-configuration","method":"list"}}]}`,
				}
			case 2:
				stopLink(t, cur)
				return mockResponse{status: 204}
			default:
				stopLink(t, cur)
				return mockResponse{status: 200, body: `{"calls":[]}`}
			}
		})

		if len(reqs) != 2 {
			t.Fatalf("captured %d requests, want 2: %+v", len(reqs), reqs)
		}
		if len(audits) != 0 {
			t.Fatalf("unexpected audits: %+v", audits)
		}

		listenReq := reqs[0]
		if listenReq.method != "GET" || listenReq.url != "https://example.test/starlink/v1/listen?after=0" {
			t.Fatalf("listen request = %s %s", listenReq.method, listenReq.url)
		}
		if listenReq.hasBody || listenReq.authorization != "Bearer tok-1" || listenReq.contentType != "" {
			t.Fatalf("listen headers/body mismatch: %+v", listenReq)
		}
		assertTimeouts(t, "listen", listenReq, 10000, 30000, 50000)

		announceReq := reqs[1]
		if announceReq.method != "PUT" || announceReq.url != "https://example.test/starlink/v1/announce/7" {
			t.Fatalf("announce request = %s %s", announceReq.method, announceReq.url)
		}
		if !announceReq.hasBody || announceReq.authorization != "Bearer tok-1" || announceReq.contentType != "application/json" {
			t.Fatalf("announce headers/body mismatch: %+v", announceReq)
		}
		assertTimeouts(t, "announce", announceReq, 10000, 10000, 30000)
	})

	t.Run("report", func(t *testing.T) {
		reqs, audits := runStarlinkLua(t, `
			local link = require "link"
			local reports = require "reports"
			local lnk = link.new("https://example.test/starlink/v1", "tok-2")
			local r = reports.new(lnk, function() error("unexpected 401") end)
			function stop_test_link()
				lnk:stop()
				r:stop()
			end
			r:put("run-1", 1, '{"id":"ev-1","run_id":"run-1","sequence":1,"event_name":"node.ready","occurred_at_ms":1,"observed_at_ms":1,"monotonic_ns":1,"context":{"agent_id":""},"payload":{},"level":"info"}')
			r:send()
		`, func(cur *moelua.State, _ capturedRequest, _ int) mockResponse {
			stopLink(t, cur)
			return mockResponse{status: 200, body: `{"run_id":"run-1","sequence":1}`}
		})

		if len(reqs) != 1 {
			t.Fatalf("captured %d requests, want 1: %+v", len(reqs), reqs)
		}
		if len(audits) != 0 {
			t.Fatalf("unexpected audits: %+v", audits)
		}

		reportReq := reqs[0]
		if reportReq.method != "POST" || reportReq.url != "https://example.test/starlink/v1/report" {
			t.Fatalf("report request = %s %s", reportReq.method, reportReq.url)
		}
		if !reportReq.hasBody || reportReq.authorization != "Bearer tok-2" || reportReq.contentType != "application/json" {
			t.Fatalf("report headers/body mismatch: %+v", reportReq)
		}
		assertTimeouts(t, "report", reportReq, 10000, 10000, 30000)
	})

	t.Run("timeout_audit_dedup_and_recovery", func(t *testing.T) {
		reqs, audits := runStarlinkLua(t, `
			local link = require "link"
			local lnk = link.new("https://example.test/starlink/v1", "tok-3")
			local v1, e1 = lnk:send("report", "POST", "report", link.REQUEST_MS, nil, "{}")
			assert(v1 == nil and e1 == nil)
			local v2, e2 = lnk:send("report", "POST", "report", link.REQUEST_MS, nil, "{}")
			assert(v2 == nil and e2 == nil)
			local v3, e3 = lnk:send("report", "POST", "report", link.REQUEST_MS, nil, "{}")
			assert(v3 == "{}" and e3 == nil)
		`, func(_ *moelua.State, _ capturedRequest, callIdx int) mockResponse {
			if callIdx <= 2 {
				return mockResponse{errCode: "timeout", errMsg: "io: read timed out after 10000ms"}
			}
			return mockResponse{status: 200, body: "{}"}
		})

		if len(reqs) != 3 {
			t.Fatalf("captured %d requests, want 3", len(reqs))
		}
		for i, req := range reqs {
			assertTimeouts(t, "report retry", req, 10000, 10000, 30000)
			if i == 0 && req.authorization != "Bearer tok-3" {
				t.Fatalf("unexpected auth header: %q", req.authorization)
			}
		}
		if len(audits) != 2 {
			t.Fatalf("captured %d audit events, want 2: %+v", len(audits), audits)
		}
		if audits[0].eventName != "starlink.failed" || audits[0].request != "report" || audits[0].errKind != "timeout" {
			t.Fatalf("first audit = %+v, want starlink.failed/report/timeout", audits[0])
		}
		if audits[1].eventName != "starlink.recovered" || audits[1].request != "report" {
			t.Fatalf("second audit = %+v, want starlink.recovered/report", audits[1])
		}
	})
}
