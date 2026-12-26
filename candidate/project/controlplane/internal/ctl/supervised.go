package ctl

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strings"
)

var supervisedID = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,95}$`)

// SupervisedClient is restricted to a numeric loopback address. It never
// proxies or follows redirects and never falls back to an anonymous step.
type SupervisedClient struct {
	client *Client
	tenant string
}

type SupervisedReceipt struct {
	Tenant  string      `json:"tenant"`
	Receipt StepReceipt `json:"receipt"`
}

type localPrincipal struct {
	tenant, token string
	transport     *http.Transport
}

func (p *localPrincipal) RoundTrip(r *http.Request) (*http.Response, error) {
	request := r.Clone(r.Context())
	request.Header.Set("Authorization", "Bearer "+p.token)
	request.Header.Set("X-Verifork-Tenant", p.tenant)
	return p.transport.RoundTrip(request)
}

func NewSupervisedClient(baseURL, tenant, token string) (*SupervisedClient, error) {
	u, err := url.Parse(baseURL)
	if err != nil || u.Scheme != "http" || u.User != nil || u.RawQuery != "" || u.Fragment != "" ||
		(u.Path != "" && u.Path != "/") || !net.ParseIP(u.Hostname()).IsLoopback() || u.Port() == "" ||
		!supervisedID.MatchString(tenant) || len(token) < 32 || len(token) > 256 || strings.ContainsAny(token, " \r\n\t") {
		return nil, errors.New("invalid local supervisor configuration")
	}
	hc := &http.Client{
		Transport:     &localPrincipal{tenant: tenant, token: token, transport: &http.Transport{DisableKeepAlives: true}},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	c, err := NewClient(baseURL, WithHTTPClient(hc))
	if err != nil {
		return nil, err
	}
	return &SupervisedClient{client: c, tenant: tenant}, nil
}

func (c *SupervisedClient) State(ctx context.Context) (*StateSnapshot, error) {
	return c.client.State(ctx)
}

// Step returns a stable committed receipt. On a lost reply, retry the same id.
func (c *SupervisedClient) Step(ctx context.Context, id string) (*SupervisedReceipt, error) {
	if !supervisedID.MatchString(id) {
		return nil, errors.New("invalid named step")
	}
	var result SupervisedReceipt
	body := controlRequest{Action: "step", RequestID: id}
	if err := c.client.doJSON(ctx, http.MethodPost, "/api/v1/supervised-step", body, &result); err != nil {
		return nil, err
	}
	if result.Tenant != c.tenant || result.Receipt.RequestID != id || result.Receipt.Tick == 0 ||
		result.Receipt.BranchID <= result.Receipt.Tick {
		return nil, errors.New("unexpected supervised receipt")
	}
	return &result, nil
}
