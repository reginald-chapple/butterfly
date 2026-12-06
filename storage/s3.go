// Copyright © 2026 Reginald Chapple (Butterfly)
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package storage

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"
)

const (
	s3ServiceName        = "s3"
	s3Algorithm          = "AWS4-HMAC-SHA256"
	s3UnsignedPayload    = "UNSIGNED-PAYLOAD"
	s3EmptyPayloadHash   = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
	defaultS3Region      = "us-east-1"
	defaultS3HTTPTimeout = 30 * time.Second
)

// S3Config configures S3Storage for AWS S3, Cloudflare R2, MinIO, or any
// S3-compatible object store using pure-Go AWS Signature Version 4.
type S3Config struct {
	Bucket               string
	Region               string
	Endpoint             string
	AccessKeyID          string
	SecretAccessKey      string
	SessionToken         string
	KeyPrefix            string
	UsePathStyle         bool
	ServerSideEncryption string
	DefaultPresignExpiry time.Duration
	MaxPresignExpiry     time.Duration
	HTTPClient           *http.Client
	// AllowPrivateEndpoints permits localhost/private IP S3 endpoints (e.g. local MinIO
	// or httptest servers). Disabled by default to mitigate SSRF against internal services
	// and cloud metadata endpoints (169.254.169.254).
	AllowPrivateEndpoints bool
	Clock                 func() time.Time
}

// S3Storage implements Storage and Presigner against S3-compatible object stores
// with pure-Go AWS SigV4 signing, private-by-default SSE headers, and SSRF defenses.
type S3Storage struct {
	cfg      S3Config
	endpoint *url.URL
	client   *http.Client
	clock    func() time.Time
	prefix   string
}

var (
	_ Storage   = (*S3Storage)(nil)
	_ Presigner = (*S3Storage)(nil)
)

// NewS3Storage validates cfg (including SSRF checks on custom endpoints) and
// returns a ready-to-use S3Storage.
func NewS3Storage(cfg S3Config) (*S3Storage, error) {
	cfg.Bucket = strings.TrimSpace(cfg.Bucket)
	if cfg.Bucket == "" || strings.ContainsAny(cfg.Bucket, "/\\ \r\n\t") {
		return nil, fmt.Errorf("%w: valid s3 bucket name is required", ErrInvalidConfig)
	}
	cfg.Region = strings.TrimSpace(cfg.Region)
	if cfg.Region == "" {
		cfg.Region = defaultS3Region
	}
	cfg.AccessKeyID = strings.TrimSpace(cfg.AccessKeyID)
	cfg.SecretAccessKey = strings.TrimSpace(cfg.SecretAccessKey)
	if cfg.AccessKeyID == "" || cfg.SecretAccessKey == "" {
		return nil, fmt.Errorf("%w: s3 access_key_id and secret_access_key are required", ErrInvalidConfig)
	}

	rawEndpoint := strings.TrimSpace(cfg.Endpoint)
	if rawEndpoint == "" {
		rawEndpoint = fmt.Sprintf("https://s3.%s.amazonaws.com", cfg.Region)
	}
	parsedEndpoint, err := validateS3Endpoint(rawEndpoint, cfg.AllowPrivateEndpoints)
	if err != nil {
		return nil, err
	}

	var prefix string
	if strings.TrimSpace(cfg.KeyPrefix) != "" {
		prefix, err = CleanPrefix(strings.TrimSpace(cfg.KeyPrefix))
		if err != nil {
			return nil, fmt.Errorf("invalid key_prefix: %w", err)
		}
	}

	client := cfg.HTTPClient
	if client == nil {
		client = newSafeS3HTTPClient(cfg.AllowPrivateEndpoints)
	}

	clock := cfg.Clock
	if clock == nil {
		clock = func() time.Time { return time.Now().UTC() }
	}

	return &S3Storage{
		cfg:      cfg,
		endpoint: parsedEndpoint,
		client:   client,
		clock:    clock,
		prefix:   prefix,
	}, nil
}

// EndpointURL returns the normalized endpoint URL string.
func (s *S3Storage) EndpointURL() string {
	return s.endpoint.String()
}

// Put uploads r to key in the configured S3 bucket using SigV4 authentication.
func (s *S3Storage) Put(ctx context.Context, key string, r io.Reader, opts ...PutOption) (*ObjectInfo, error) {
	clean, err := CleanKey(key)
	if err != nil {
		return nil, err
	}
	if r == nil {
		return nil, fmt.Errorf("%w: reader must not be nil", ErrInvalidConfig)
	}
	o := resolvePutOptions(opts)

	var reader io.Reader = r
	if o.MaxBytes > 0 {
		reader = io.LimitReader(r, o.MaxBytes+1)
	}
	payload, err := io.ReadAll(reader)
	if err != nil {
		return nil, fmt.Errorf("reading payload for %q: %w", clean, err)
	}
	if o.MaxBytes > 0 && int64(len(payload)) > o.MaxBytes {
		return nil, fmt.Errorf("%w: limit %d bytes", ErrPayloadTooLarge, o.MaxBytes)
	}

	ct := o.ContentType
	if ct == "" {
		ct = detectContentType(clean, payload[:min(len(payload), 512)])
	}
	payloadHash := sha256HexBytes(payload)

	objURL := s.objectURL(s.fullKey(clean), nil)
	req, err := http.NewRequestWithContext(ctx, http.MethodPut, objURL, bytes.NewReader(payload))
	if err != nil {
		return nil, err
	}
	req.ContentLength = int64(len(payload))
	req.Header.Set("Content-Type", ct)
	if s.cfg.ServerSideEncryption != "" {
		req.Header.Set("x-amz-server-side-encryption", s.cfg.ServerSideEncryption)
	}
	for k, v := range o.Metadata {
		if strings.ContainsAny(k+v, "\r\n\x00") {
			return nil, fmt.Errorf("%w: illegal control character in metadata", ErrInvalidKey)
		}
		req.Header.Set("x-amz-meta-"+strings.ToLower(strings.TrimSpace(k)), v)
	}

	s.signRequest(req, payloadHash, s.clock().UTC())

	resp, err := s.client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("s3 PutObject %q: %w", clean, err)
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, s3HTTPError("PutObject", clean, resp)
	}

	etag := resp.Header.Get("ETag")
	if etag == "" {
		etag = `"` + payloadHash + `"`
	}
	return &ObjectInfo{
		Key:          clean,
		Size:         int64(len(payload)),
		ContentType:  ct,
		ETag:         etag,
		LastModified: s.clock().UTC(),
		Metadata:     o.Metadata,
	}, nil
}

// Open downloads key from S3 and returns its streaming body and ObjectInfo.
func (s *S3Storage) Open(ctx context.Context, key string) (io.ReadCloser, *ObjectInfo, error) {
	clean, err := CleanKey(key)
	if err != nil {
		return nil, nil, err
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, s.objectURL(s.fullKey(clean), nil), nil)
	if err != nil {
		return nil, nil, err
	}
	s.signRequest(req, s3EmptyPayloadHash, s.clock().UTC())

	resp, err := s.client.Do(req)
	if err != nil {
		return nil, nil, fmt.Errorf("s3 GetObject %q: %w", clean, err)
	}
	if resp.StatusCode == http.StatusNotFound {
		_ = resp.Body.Close()
		return nil, nil, ErrNotFound
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		defer func() { _ = resp.Body.Close() }()
		return nil, nil, s3HTTPError("GetObject", clean, resp)
	}

	info := infoFromS3Headers(clean, resp.Header, resp.ContentLength)
	return resp.Body, info, nil
}

// Stat fetches object metadata via S3 HeadObject.
func (s *S3Storage) Stat(ctx context.Context, key string) (*ObjectInfo, error) {
	clean, err := CleanKey(key)
	if err != nil {
		return nil, err
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodHead, s.objectURL(s.fullKey(clean), nil), nil)
	if err != nil {
		return nil, err
	}
	s.signRequest(req, s3EmptyPayloadHash, s.clock().UTC())

	resp, err := s.client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("s3 HeadObject %q: %w", clean, err)
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode == http.StatusNotFound {
		return nil, ErrNotFound
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, s3HTTPError("HeadObject", clean, resp)
	}
	return infoFromS3Headers(clean, resp.Header, resp.ContentLength), nil
}

// Delete deletes key via S3 DeleteObject.
func (s *S3Storage) Delete(ctx context.Context, key string) error {
	clean, err := CleanKey(key)
	if err != nil {
		return err
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodDelete, s.objectURL(s.fullKey(clean), nil), nil)
	if err != nil {
		return err
	}
	s.signRequest(req, s3EmptyPayloadHash, s.clock().UTC())

	resp, err := s.client.Do(req)
	if err != nil {
		return fmt.Errorf("s3 DeleteObject %q: %w", clean, err)
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode == http.StatusNotFound {
		return nil
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return s3HTTPError("DeleteObject", clean, resp)
	}
	return nil
}

// Exists checks whether key exists in the S3 bucket via HeadObject.
func (s *S3Storage) Exists(ctx context.Context, key string) (bool, error) {
	_, err := s.Stat(ctx, key)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			return false, nil
		}
		return false, err
	}
	return true, nil
}

type listBucketResultV2 struct {
	Contents []struct {
		Key          string `xml:"Key"`
		Size         int64  `xml:"Size"`
		ETag         string `xml:"ETag"`
		LastModified string `xml:"LastModified"`
	} `xml:"Contents"`
}

// List enumerates objects matching prefix via S3 ListObjectsV2.
func (s *S3Storage) List(ctx context.Context, prefix string) ([]ObjectInfo, error) {
	cleanPrefix, err := CleanPrefix(prefix)
	if err != nil {
		return nil, err
	}

	q := url.Values{}
	q.Set("list-type", "2")
	fullPrefix := s.fullKey(cleanPrefix)
	if fullPrefix != "" {
		q.Set("prefix", fullPrefix)
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, s.bucketURL(q), nil)
	if err != nil {
		return nil, err
	}
	s.signRequest(req, s3EmptyPayloadHash, s.clock().UTC())

	resp, err := s.client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("s3 ListObjectsV2: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, s3HTTPError("ListObjectsV2", cleanPrefix, resp)
	}

	var parsed listBucketResultV2
	if err := xml.NewDecoder(io.LimitReader(resp.Body, 10<<20)).Decode(&parsed); err != nil {
		return nil, fmt.Errorf("decoding s3 ListObjectsV2 XML: %w", err)
	}

	out := make([]ObjectInfo, 0, len(parsed.Contents))
	for _, item := range parsed.Contents {
		relKey := item.Key
		if s.prefix != "" {
			relKey = strings.TrimPrefix(relKey, s.prefix+"/")
		}
		modTime, _ := time.Parse(time.RFC3339Nano, item.LastModified)
		out = append(out, ObjectInfo{
			Key:          relKey,
			Size:         item.Size,
			ETag:         item.ETag,
			LastModified: modTime.UTC(),
		})
	}
	return out, nil
}

// PresignGet generates an AWS SigV4 query-string presigned GET URL for direct client download.
func (s *S3Storage) PresignGet(ctx context.Context, key string, opts ...PresignOption) (*PresignedURL, error) {
	return s.presign(ctx, http.MethodGet, key, opts...)
}

// PresignPut generates an AWS SigV4 query-string presigned PUT URL for direct client upload.
func (s *S3Storage) PresignPut(ctx context.Context, key string, opts ...PresignOption) (*PresignedURL, error) {
	return s.presign(ctx, http.MethodPut, key, opts...)
}

func (s *S3Storage) presign(ctx context.Context, method, key string, opts ...PresignOption) (*PresignedURL, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	clean, err := CleanKey(key)
	if err != nil {
		return nil, err
	}
	o, err := resolvePresignOptions(opts, s.cfg.DefaultPresignExpiry, s.cfg.MaxPresignExpiry)
	if err != nil {
		return nil, err
	}

	now := s.clock().UTC()
	amzDate := now.Format("20060102T150405Z")
	dateStamp := now.Format("20060102")
	scope := fmt.Sprintf("%s/%s/%s/aws4_request", dateStamp, s.cfg.Region, s3ServiceName)

	rawURL := s.objectURL(s.fullKey(clean), nil)
	u, err := url.Parse(rawURL)
	if err != nil {
		return nil, err
	}

	signedHeaderNames := []string{"host"}
	canonicalHeaders := fmt.Sprintf("host:%s\n", u.Host)
	var clientHeaders map[string]string
	if method == http.MethodPut && o.ContentType != "" {
		signedHeaderNames = []string{"content-type", "host"}
		canonicalHeaders = fmt.Sprintf("content-type:%s\nhost:%s\n", o.ContentType, u.Host)
		clientHeaders = map[string]string{"Content-Type": o.ContentType}
	}
	signedHeaders := strings.Join(signedHeaderNames, ";")

	q := u.Query()
	q.Set("X-Amz-Algorithm", s3Algorithm)
	q.Set("X-Amz-Credential", s.cfg.AccessKeyID+"/"+scope)
	q.Set("X-Amz-Date", amzDate)
	q.Set("X-Amz-Expires", strconv.FormatInt(int64(o.Expiry.Seconds()), 10))
	q.Set("X-Amz-SignedHeaders", signedHeaders)
	if s.cfg.SessionToken != "" {
		q.Set("X-Amz-Security-Token", s.cfg.SessionToken)
	}
	if method == http.MethodGet && o.ContentDisposition != "" {
		q.Set("response-content-disposition", o.ContentDisposition)
	}

	canonicalURI := awsCanonicalURI(u.Path)
	canonicalQuery := awsCanonicalQuery(q)
	canonicalReq := strings.Join([]string{
		method,
		canonicalURI,
		canonicalQuery,
		canonicalHeaders,
		signedHeaders,
		s3UnsignedPayload,
	}, "\n")

	stringToSign := strings.Join([]string{
		s3Algorithm,
		amzDate,
		scope,
		sha256HexString(canonicalReq),
	}, "\n")

	signingKey := awsSigningKey(s.cfg.SecretAccessKey, dateStamp, s.cfg.Region, s3ServiceName)
	signature := hex.EncodeToString(hmacSHA256(signingKey, stringToSign))

	u.RawQuery = canonicalQuery + "&X-Amz-Signature=" + signature
	return &PresignedURL{
		URL:       u.String(),
		Method:    method,
		Headers:   clientHeaders,
		ExpiresAt: now.Add(o.Expiry),
	}, nil
}

func (s *S3Storage) fullKey(clean string) string {
	if s.prefix == "" {
		return clean
	}
	if clean == "" {
		return s.prefix
	}
	return s.prefix + "/" + clean
}

func (s *S3Storage) bucketURL(query url.Values) string {
	u := *s.endpoint
	basePath := strings.TrimRight(u.Path, "/")
	if s.cfg.UsePathStyle {
		u.Path = basePath + "/" + s.cfg.Bucket
	} else {
		u.Host = s.cfg.Bucket + "." + u.Host
		if basePath == "" {
			u.Path = "/"
		} else {
			u.Path = basePath
		}
	}
	if len(query) > 0 {
		u.RawQuery = query.Encode()
	}
	return u.String()
}

func (s *S3Storage) objectURL(fullKey string, query url.Values) string {
	u := *s.endpoint
	basePath := strings.TrimRight(u.Path, "/")
	if s.cfg.UsePathStyle {
		u.Path = basePath + "/" + s.cfg.Bucket + "/" + fullKey
	} else {
		u.Host = s.cfg.Bucket + "." + u.Host
		u.Path = basePath + "/" + fullKey
	}
	if len(query) > 0 {
		u.RawQuery = query.Encode()
	}
	return u.String()
}

func (s *S3Storage) signRequest(req *http.Request, payloadHash string, now time.Time) {
	amzDate := now.UTC().Format("20060102T150405Z")
	dateStamp := now.UTC().Format("20060102")
	scope := fmt.Sprintf("%s/%s/%s/aws4_request", dateStamp, s.cfg.Region, s3ServiceName)

	req.Header.Set("x-amz-date", amzDate)
	req.Header.Set("x-amz-content-sha256", payloadHash)
	if s.cfg.SessionToken != "" {
		req.Header.Set("x-amz-security-token", s.cfg.SessionToken)
	}

	host := req.Host
	if host == "" {
		host = req.URL.Host
	}

	headersToSign := map[string]string{
		"host":                 host,
		"x-amz-content-sha256": payloadHash,
		"x-amz-date":           amzDate,
	}
	if s.cfg.SessionToken != "" {
		headersToSign["x-amz-security-token"] = s.cfg.SessionToken
	}
	for k, vals := range req.Header {
		lk := strings.ToLower(k)
		if lk == "content-type" || strings.HasPrefix(lk, "x-amz-") {
			trimmed := make([]string, len(vals))
			for i, v := range vals {
				trimmed[i] = strings.TrimSpace(v)
			}
			headersToSign[lk] = strings.Join(trimmed, ",")
		}
	}

	keys := make([]string, 0, len(headersToSign))
	for k := range headersToSign {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	var canonHeaders strings.Builder
	for _, k := range keys {
		canonHeaders.WriteString(k)
		canonHeaders.WriteByte(':')
		canonHeaders.WriteString(headersToSign[k])
		canonHeaders.WriteByte('\n')
	}
	signedHeaders := strings.Join(keys, ";")

	canonicalReq := strings.Join([]string{
		req.Method,
		awsCanonicalURI(req.URL.Path),
		awsCanonicalQuery(req.URL.Query()),
		canonHeaders.String(),
		signedHeaders,
		payloadHash,
	}, "\n")

	stringToSign := strings.Join([]string{
		s3Algorithm,
		amzDate,
		scope,
		sha256HexString(canonicalReq),
	}, "\n")

	signingKey := awsSigningKey(s.cfg.SecretAccessKey, dateStamp, s.cfg.Region, s3ServiceName)
	signature := hex.EncodeToString(hmacSHA256(signingKey, stringToSign))

	authHeader := fmt.Sprintf("%s Credential=%s/%s, SignedHeaders=%s, Signature=%s",
		s3Algorithm, s.cfg.AccessKeyID, scope, signedHeaders, signature)
	req.Header.Set("Authorization", authHeader)
}

func validateS3Endpoint(raw string, allowPrivate bool) (*url.URL, error) {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return nil, fmt.Errorf("%w: invalid s3 endpoint %q", ErrUnsafeEndpoint, raw)
	}
	if u.Scheme != "https" && u.Scheme != "http" {
		return nil, fmt.Errorf("%w: unsupported scheme %q", ErrUnsafeEndpoint, u.Scheme)
	}
	if u.User != nil {
		return nil, fmt.Errorf("%w: embedded credentials not allowed in endpoint URL", ErrUnsafeEndpoint)
	}
	host := u.Hostname()
	if host == "" {
		return nil, fmt.Errorf("%w: missing hostname", ErrUnsafeEndpoint)
	}
	if !allowPrivate {
		if strings.EqualFold(host, "localhost") || strings.HasSuffix(strings.ToLower(host), ".localhost") {
			return nil, fmt.Errorf("%w: localhost endpoint blocked (enable AllowPrivateEndpoints for local dev)", ErrUnsafeEndpoint)
		}
		if addr, err := netip.ParseAddr(host); err == nil {
			if isBlockedSSRFAddr(addr) {
				return nil, fmt.Errorf("%w: private/metadata IP %s blocked", ErrUnsafeEndpoint, addr)
			}
		}
	}
	return u, nil
}

func newSafeS3HTTPClient(allowPrivate bool) *http.Client {
	dialer := &net.Dialer{
		Timeout:   10 * time.Second,
		KeepAlive: 30 * time.Second,
	}
	transport := &http.Transport{
		MaxIdleConns:        100,
		IdleConnTimeout:     90 * time.Second,
		TLSHandshakeTimeout: 10 * time.Second,
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			if allowPrivate {
				return dialer.DialContext(ctx, network, addr)
			}
			host, port, err := net.SplitHostPort(addr)
			if err != nil {
				return nil, err
			}
			ips, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
			if err != nil {
				return nil, err
			}
			for _, ip := range ips {
				if isBlockedSSRFAddr(ip) {
					return nil, fmt.Errorf("%w: resolved IP %s is private or link-local", ErrUnsafeEndpoint, ip)
				}
			}
			if len(ips) == 0 {
				return nil, fmt.Errorf("%w: no IP addresses resolved for %q", ErrUnsafeEndpoint, host)
			}
			return dialer.DialContext(ctx, network, net.JoinHostPort(ips[0].String(), port))
		},
	}
	return &http.Client{
		Transport: transport,
		Timeout:   defaultS3HTTPTimeout,
	}
}

func isBlockedSSRFAddr(ip netip.Addr) bool {
	ip = ip.Unmap()
	return ip.IsLoopback() ||
		ip.IsPrivate() ||
		ip.IsLinkLocalUnicast() ||
		ip.IsLinkLocalMulticast() ||
		ip.IsUnspecified() ||
		ip.IsMulticast()
}

func infoFromS3Headers(key string, h http.Header, contentLen int64) *ObjectInfo {
	size := contentLen
	if size < 0 {
		if cl := h.Get("Content-Length"); cl != "" {
			if parsed, err := strconv.ParseInt(cl, 10, 64); err == nil {
				size = parsed
			}
		}
	}
	var modTime time.Time
	if lm := h.Get("Last-Modified"); lm != "" {
		if parsed, err := http.ParseTime(lm); err == nil {
			modTime = parsed.UTC()
		}
	}
	meta := make(map[string]string)
	for k, vals := range h {
		lk := strings.ToLower(k)
		if strings.HasPrefix(lk, "x-amz-meta-") && len(vals) > 0 {
			meta[strings.TrimPrefix(lk, "x-amz-meta-")] = vals[0]
		}
	}
	if len(meta) == 0 {
		meta = nil
	}
	return &ObjectInfo{
		Key:          key,
		Size:         size,
		ContentType:  h.Get("Content-Type"),
		ETag:         h.Get("ETag"),
		LastModified: modTime,
		Metadata:     meta,
	}
}

func s3HTTPError(op, key string, resp *http.Response) error {
	snippet, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
	return fmt.Errorf("s3 %s %q failed with status %d: %s", op, key, resp.StatusCode, strings.TrimSpace(string(snippet)))
}

func awsSigningKey(secret, dateStamp, region, service string) []byte {
	kDate := hmacSHA256([]byte("AWS4"+secret), dateStamp)
	kRegion := hmacSHA256(kDate, region)
	kService := hmacSHA256(kRegion, service)
	return hmacSHA256(kService, "aws4_request")
}

func hmacSHA256(key []byte, data string) []byte {
	h := hmac.New(sha256.New, key)
	h.Write([]byte(data))
	return h.Sum(nil)
}

func sha256HexBytes(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func sha256HexString(s string) string {
	return sha256HexBytes([]byte(s))
}

func awsCanonicalURI(p string) string {
	if p == "" {
		return "/"
	}
	var b strings.Builder
	for i := 0; i < len(p); i++ {
		c := p[i]
		if c == '/' || isAWSUnreserved(c) {
			b.WriteByte(c)
		} else {
			fmt.Fprintf(&b, "%%%02X", c)
		}
	}
	return b.String()
}

func awsCanonicalQuery(q url.Values) string {
	if len(q) == 0 {
		return ""
	}
	keys := make([]string, 0, len(q))
	for k := range q {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	var pairs []string
	for _, k := range keys {
		vals := append([]string(nil), q[k]...)
		sort.Strings(vals)
		ek := awsURIEncode(k)
		for _, v := range vals {
			pairs = append(pairs, ek+"="+awsURIEncode(v))
		}
	}
	return strings.Join(pairs, "&")
}

func awsURIEncode(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		c := s[i]
		if isAWSUnreserved(c) {
			b.WriteByte(c)
		} else {
			fmt.Fprintf(&b, "%%%02X", c)
		}
	}
	return b.String()
}

func isAWSUnreserved(c byte) bool {
	return (c >= 'A' && c <= 'Z') ||
		(c >= 'a' && c <= 'z') ||
		(c >= '0' && c <= '9') ||
		c == '-' || c == '_' || c == '.' || c == '~'
}
