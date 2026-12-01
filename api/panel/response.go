package panel

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"

	"github.com/go-resty/resty/v2"
)

type responseEnvelope struct {
	Code int    `json:"code"`
	Msg  string `json:"msg"`
}

func checkHTTPResponse(r *resty.Response, url string) error {
	if r == nil {
		return fmt.Errorf("服务端返回为空")
	}
	if r.StatusCode() >= http.StatusBadRequest {
		return fmt.Errorf("访问 %s 失败: %s", url, string(r.Body()))
	}
	return nil
}

func checkPanelEnvelope(code int, msg, url string) error {
	if code == 0 || code == http.StatusOK {
		return nil
	}
	if strings.TrimSpace(msg) == "" {
		msg = "面板返回错误"
	}
	return fmt.Errorf("访问 %s 失败: code=%d msg=%s", url, code, msg)
}

func checkPanelResponse(r *resty.Response, url string) error {
	if isProtobufResponse(r) {
		result, err := unmarshalProtobufResult(r.Body())
		if err != nil {
			return err
		}
		if err := checkHTTPResponse(r, url); err != nil {
			return err
		}
		return checkPanelEnvelope(int(result.Code), result.Message, url)
	}
	if err := checkHTTPResponse(r, url); err != nil {
		return err
	}
	body := r.Body()
	if len(body) == 0 {
		return nil
	}
	var resp responseEnvelope
	if err := json.Unmarshal(body, &resp); err != nil {
		return fmt.Errorf("解码响应体失败: %w", err)
	}
	return checkPanelEnvelope(resp.Code, resp.Msg, url)
}

// The panel authenticates via a query parameter. net/http includes the full
// URL in transport errors (including EOF after a committed POST).
func safeTransportError(err error) error {
	if failure, ok := errors.AsType[*url.Error](err); ok {
		u, e := url.Parse(failure.URL)
		endpoint := "panel"
		if e == nil {
			u.RawQuery = ""
			u.ForceQuery = false
			u.Fragment = ""
			u.User = nil
			endpoint = u.String()
		}
		return &url.Error{Op: failure.Op, URL: endpoint, Err: safeTransportError(failure.Err)}
	}
	return err
}

// checkTrafficResponse requires the committed batch key and an explicit
// success envelope before a listener batch may be removed from disk.
func (c *NodeClient) checkTrafficResponse(r *resty.Response, endpoint, id string) error {
	if c.ListenerID == "" {
		return checkPanelResponse(r, c.APIHost+endpoint)
	}
	if r == nil || r.StatusCode() != http.StatusOK || r.Header().Get("Idempotency-Key") != id {
		return fmt.Errorf("listener traffic batch %s was not acknowledged at %s", id, endpoint)
	}
	if isProtobufResponse(r) {
		reply, err := unmarshalProtobufResult(r.Body())
		if err != nil {
			return err
		}
		if reply.Code == http.StatusOK {
			return nil
		}
	} else {
		var reply responseEnvelope
		if err := json.Unmarshal(r.Body(), &reply); err != nil {
			return fmt.Errorf("invalid listener traffic receipt: %w", err)
		}
		if reply.Code == http.StatusOK {
			return nil
		}
	}
	return errors.New("listener traffic receipt did not confirm success")
}
