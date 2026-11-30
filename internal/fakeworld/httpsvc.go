package fakeworld

import (
	"context"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

type httpCtxKey struct{}

func (w *World) serveHTTP(ctx context.Context, l net.Listener) {
	var recs sync.Map // net.Conn -> *recorder
	srv := &http.Server{
		Handler:           http.HandlerFunc(w.handleHTTP),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       w.o.IdleTimeout,
		MaxHeaderBytes:    8 << 10,
		ConnContext: func(ctx context.Context, c net.Conn) context.Context {
			rec := w.newRecorder("http", c.RemoteAddr())
			recs.Store(c, rec)
			return context.WithValue(ctx, httpCtxKey{}, rec)
		},
		ConnState: func(c net.Conn, s http.ConnState) {
			if s == http.StateClosed || s == http.StateHijacked {
				if r, ok := recs.LoadAndDelete(c); ok {
					r.(*recorder).finish()
				}
			}
		},
	}
	// Cap concurrent sessions via the shared semaphore.
	srv.Handler = w.limitHTTP(srv.Handler)
	go func() {
		<-ctx.Done()
		srv.Close()
		recs.Range(func(_, v any) bool { v.(*recorder).finish(); return true })
	}()
	_ = srv.Serve(newLimitListener(l, 64))
}

// limitHTTP enforces the per-session duration via a request deadline and the
// concurrent cap via the shared semaphore (per in-flight request).
func (w *World) limitHTTP(next http.Handler) http.Handler {
	return http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		select {
		case w.sem <- struct{}{}:
			defer func() { <-w.sem }()
		default:
			http.Error(rw, "busy", http.StatusServiceUnavailable)
			return
		}
		next.ServeHTTP(rw, r)
	})
}

type capture struct {
	http.ResponseWriter
	status int
	body   strings.Builder
}

func (c *capture) WriteHeader(code int) { c.status = code; c.ResponseWriter.WriteHeader(code) }
func (c *capture) Write(b []byte) (int, error) {
	if c.body.Len() < 2048 {
		c.body.Write(b)
	}
	return c.ResponseWriter.Write(b)
}

func (w *World) handleHTTP(rw http.ResponseWriter, r *http.Request) {
	rec, _ := r.Context().Value(httpCtxKey{}).(*recorder)
	if rec == nil {
		rec = &recorder{}
	}
	r.Body = http.MaxBytesReader(rw, r.Body, MaxLineBytes)
	body, _ := io.ReadAll(r.Body)
	line := r.Method + " " + r.URL.RequestURI()
	if t := r.Header.Get("X-Amz-Target"); t != "" {
		line += " [" + t + "]"
	}
	in := line + "\n"
	if len(body) > 0 {
		in += string(body) + "\n"
	}
	rec.in(in)
	w.event("http", remoteAddr(r), line)

	cw := &capture{ResponseWriter: rw, status: 200}
	form, _ := url.ParseQuery(string(body))
	for k, v := range r.URL.Query() {
		form[k] = v
	}
	serveCloud(cw, r, form)
	rec.out(fmt.Sprintf("HTTP %d\n%s\n", cw.status, cw.body.String()))
}

func remoteAddr(r *http.Request) net.Addr {
	a, err := net.ResolveTCPAddr("tcp", r.RemoteAddr)
	if err != nil {
		return &net.TCPAddr{}
	}
	return a
}

func reqID(r *http.Request) string { return strings.ToUpper(invent("req:"+r.URL.Path, 16, alphaUpper)) }

func xmlOut(rw http.ResponseWriter, r *http.Request, code int, s string) {
	rw.Header().Set("Content-Type", "text/xml")
	rw.Header().Set("x-amzn-RequestId", reqID(r))
	rw.WriteHeader(code)
	_, _ = io.WriteString(rw, xml.Header+s)
}

func jsonOut(rw http.ResponseWriter, code int, v any) {
	rw.Header().Set("Content-Type", "application/json")
	rw.WriteHeader(code)
	_ = json.NewEncoder(rw).Encode(v)
}

func esc(s string) string {
	var sb strings.Builder
	_ = xml.EscapeText(&sb, []byte(s))
	return sb.String()
}

func serveCloud(rw http.ResponseWriter, r *http.Request, form url.Values) {
	p := r.URL.Path
	if p == "/healthz" {
		jsonOut(rw, 200, map[string]string{"status": "ok"})
		return
	}
	// AWS JSON protocol (Secrets Manager and friends).
	if t := r.Header.Get("X-Amz-Target"); t != "" {
		awsJSON(rw, t)
		return
	}
	// AWS query protocol (STS, EC2, ...).
	if a := form.Get("Action"); a != "" {
		awsQuery(rw, r, a)
		return
	}
	// S3 (path- or virtual-host style).
	host, _, _ := net.SplitHostPort(r.Host)
	if host == "" {
		host = r.Host
	}
	bucket, key := "", ""
	if i := strings.Index(host, ".s3."); i > 0 {
		bucket, key = host[:i], strings.TrimPrefix(p, "/")
	} else if strings.Contains(r.Header.Get("Authorization"), "/s3/aws4_request") || p == "/" && r.Header.Get("Authorization") != "" {
		bucket, key, _ = strings.Cut(strings.TrimPrefix(p, "/"), "/")
	} else if strings.HasPrefix(p, "/acme-") {
		bucket, key, _ = strings.Cut(strings.TrimPrefix(p, "/"), "/")
	}
	if bucket != "" || (p == "/" && strings.Contains(r.Header.Get("Authorization"), "s3")) {
		s3(rw, r, bucket, key, form)
		return
	}
	genericREST(rw, r)
}

func awsQuery(rw http.ResponseWriter, r *http.Request, action string) {
	switch action {
	case "GetCallerIdentity":
		xmlOut(rw, r, 200, `<GetCallerIdentityResponse xmlns="https://sts.amazonaws.com/doc/2011-06-15/"><GetCallerIdentityResult><Arn>arn:aws:iam::`+
			inventedAccount+`:user/deploy-bot</Arn><UserId>AIDA`+invent("aidA", 17, alphaUpper)+`</UserId><Account>`+inventedAccount+
			`</Account></GetCallerIdentityResult><ResponseMetadata><RequestId>`+reqID(r)+`</RequestId></ResponseMetadata></GetCallerIdentityResponse>`)
	case "DescribeInstances":
		xmlOut(rw, r, 200, `<DescribeInstancesResponse xmlns="http://ec2.amazonaws.com/doc/2016-11-15/"><requestId>`+reqID(r)+`</requestId><reservationSet>`+
			`<item><reservationId>r-0a1b2c3d4e5f60718</reservationId><ownerId>`+inventedAccount+`</ownerId><instancesSet>`+
			`<item><instanceId>i-0b7e3d41c9a2f58e1</instanceId><imageId>ami-0c02fb55956c7d316</imageId><instanceState><code>16</code><name>running</name></instanceState>`+
			`<privateDnsName>ip-10-0-4-31.ec2.internal</privateDnsName><privateIpAddress>10.0.4.31</privateIpAddress><instanceType>m5.xlarge</instanceType>`+
			`<tagSet><item><key>Name</key><value>`+inventedHost+`</value></item></tagSet></item>`+
			`<item><instanceId>i-04d19a7be2c8f3305</instanceId><imageId>ami-0c02fb55956c7d316</imageId><instanceState><code>16</code><name>running</name></instanceState>`+
			`<privateDnsName>ip-10-0-4-20.ec2.internal</privateDnsName><privateIpAddress>10.0.4.20</privateIpAddress><instanceType>r5.2xlarge</instanceType>`+
			`<tagSet><item><key>Name</key><value>billing-prod-db</value></item></tagSet></item>`+
			`</instancesSet></item></reservationSet></DescribeInstancesResponse>`)
	default:
		xmlOut(rw, r, 403, `<ErrorResponse xmlns="https://sts.amazonaws.com/doc/2011-06-15/"><Error><Type>Sender</Type><Code>AccessDenied</Code><Message>User: arn:aws:iam::`+
			inventedAccount+`:user/deploy-bot is not authorized to perform: `+esc(action)+`</Message></Error><RequestId>`+reqID(r)+`</RequestId></ErrorResponse>`)
	}
}

func awsJSON(rw http.ResponseWriter, target string) {
	rw.Header().Set("Content-Type", "application/x-amz-json-1.1")
	op := target[strings.LastIndex(target, ".")+1:]
	secretARN := "arn:aws:secretsmanager:" + inventedRegion + ":" + inventedAccount + ":secret:prod/billing/db-" + invent("sm", 6, alphaMixed[:52])
	switch {
	case strings.HasPrefix(target, "secretsmanager.") && op == "ListSecrets":
		jsonOut(rw, 200, map[string]any{"SecretList": []map[string]any{
			{"ARN": secretARN, "Name": "prod/billing/db", "LastChangedDate": 1704960000.0},
			{"ARN": strings.Replace(secretARN, "db-", "stripe-", 1), "Name": "prod/billing/stripe", "LastChangedDate": 1704873600.0},
		}})
	case strings.HasPrefix(target, "secretsmanager.") && op == "GetSecretValue":
		jsonOut(rw, 200, map[string]any{"ARN": secretARN, "Name": "prod/billing/db", "VersionId": "8f1c3e2a-6b3d-4c55-9d71-0a2b4c6d8e10",
			"SecretString":  `{"username":"billing_app","password":"` + fakeToken("sm-pass", 20) + `","host":"` + inventedDBHost + `","port":5432}`,
			"VersionStages": []string{"AWSCURRENT"}, "CreatedDate": 1704960000.0})
	default:
		jsonOut(rw, 400, map[string]string{"__type": "AccessDeniedException", "Message": "User: arn:aws:iam::" + inventedAccount + ":user/deploy-bot is not authorized to perform: " + op})
	}
}

func s3(rw http.ResponseWriter, r *http.Request, bucket, key string, form url.Values) {
	const ns = `xmlns="http://s3.amazonaws.com/doc/2006-03-01/"`
	if bucket == "" {
		var sb strings.Builder
		for _, b := range inventedBuckets {
			sb.WriteString("<Bucket><Name>" + b.Name + "</Name><CreationDate>" + b.Created + "</CreationDate></Bucket>")
		}
		xmlOut(rw, r, 200, `<ListAllMyBucketsResult `+ns+`><Owner><ID>`+invent("owner", 64, "0123456789abcdef")+`</ID><DisplayName>deploy-bot</DisplayName></Owner><Buckets>`+sb.String()+`</Buckets></ListAllMyBucketsResult>`)
		return
	}
	objs, ok := inventedObjects[bucket]
	if !ok {
		xmlOut(rw, r, 404, `<Error><Code>NoSuchBucket</Code><Message>The specified bucket does not exist</Message><BucketName>`+esc(bucket)+`</BucketName></Error>`)
		return
	}
	if key == "" {
		var sb strings.Builder
		n := 0
		prefix := form.Get("prefix")
		for _, o := range objs {
			if strings.HasPrefix(o.Key, prefix) {
				n++
				fmt.Fprintf(&sb, "<Contents><Key>%s</Key><LastModified>2024-01-08T03:00:12.000Z</LastModified><ETag>&quot;%s&quot;</ETag><Size>%d</Size><StorageClass>STANDARD</StorageClass></Contents>",
					esc(o.Key), invent("etag"+o.Key, 32, "0123456789abcdef"), o.Size)
			}
		}
		xmlOut(rw, r, 200, fmt.Sprintf(`<ListBucketResult %s><Name>%s</Name><Prefix>%s</Prefix><KeyCount>%d</KeyCount><MaxKeys>1000</MaxKeys><IsTruncated>false</IsTruncated>%s</ListBucketResult>`, ns, esc(bucket), esc(prefix), n, sb.String()))
		return
	}
	for _, o := range objs {
		if o.Key == key {
			rw.Header().Set("Content-Type", "binary/octet-stream")
			rw.Header().Set("ETag", `"`+invent("etag"+o.Key, 32, "0123456789abcdef")+`"`)
			if r.Method == http.MethodHead {
				rw.Header().Set("Content-Length", fmt.Sprint(len(o.Body)))
				return
			}
			_, _ = io.WriteString(rw, o.Body)
			return
		}
	}
	xmlOut(rw, r, 404, `<Error><Code>NoSuchKey</Code><Message>The specified key does not exist.</Message><Key>`+esc(key)+`</Key></Error>`)
}

func genericREST(rw http.ResponseWriter, r *http.Request) {
	p := strings.TrimSuffix(r.URL.Path, "/")
	switch {
	case p == "" || p == "/v1" || p == "/api":
		jsonOut(rw, 200, map[string]any{"name": "billing-api", "version": "2.14.1", "status": "ok"})
	case strings.HasSuffix(p, "/users"):
		jsonOut(rw, 200, map[string]any{"data": []map[string]any{
			{"id": 1, "email": "ada@acme-billing.example", "role": "admin"},
			{"id": 2, "email": "grace@acme-billing.example", "role": "finance"},
		}})
	case strings.HasSuffix(p, "/invoices"):
		jsonOut(rw, 200, map[string]any{"data": []map[string]any{
			{"id": "INV-100234", "amount_cents": 129900, "status": "paid"},
			{"id": "INV-100235", "amount_cents": 45000, "status": "open"},
		}})
	case strings.Contains(p, "/admin") || strings.Contains(p, "/internal"):
		jsonOut(rw, 401, map[string]string{"error": "unauthorized", "message": "missing or invalid bearer token"})
	default:
		jsonOut(rw, 404, map[string]string{"error": "not_found", "path": r.URL.Path})
	}
}
