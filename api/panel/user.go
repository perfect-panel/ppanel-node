package panel

import (
	"context"
	"crypto/rand"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"fmt"
	"io"
	"path"

	"github.com/perfect-panel/ppanel-node/common/trafficoutbox"

	"google.golang.org/protobuf/proto"

	serverv1 "github.com/perfect-panel/ppanel-node/api/server/v1"
)

type OnlineUser struct {
	UID int    `json:"uid"`
	IP  string `json:"ip"`
}

type UserInfo struct {
	Id          int    `json:"id"`
	Uuid        string `json:"uuid"`
	SpeedLimit  int    `json:"speed_limit"`
	DeviceLimit int    `json:"device_limit"`
}

type UserListBody struct {
	Users []UserInfo `json:"users"`
}

type UserOnlineBody struct {
	Users []OnlineUser `json:"users"`
}

type AliveMap struct {
	Alive map[int]int `json:"alive"`
}

func (c *NodeClient) GetUserList(ctx context.Context) ([]UserInfo, error) {
	if c.UseProtobuf {
		return c.getUserListProtobuf(ctx)
	}
	p := c.endpoint("/v1/server/user")
	r, err := c.Client.R().
		SetContext(ctx).
		SetHeader("If-None-Match", c.userEtag).
		ForceContentType("application/json").
		SetDoNotParseResponse(true).
		Get(p)
	if r == nil || r.RawResponse == nil {
		return nil, fmt.Errorf("服务端响应为空")
	}
	defer r.RawResponse.Body.Close()

	if r.StatusCode() == 304 {
		return nil, nil
	}

	if err != nil {
		return nil, fmt.Errorf("访问 %s 失败: %s", path.Join(c.APIHost+p), safeTransportError(err))
	}
	if r.StatusCode() >= 400 {
		body := r.Body()
		return nil, fmt.Errorf("访问 %s 失败: %s", path.Join(c.APIHost+p), string(body))
	}
	users, err := decodeUserList(r.RawResponse.Body)
	if err != nil {
		return nil, err
	}
	c.userEtag = r.Header().Get("ETag")
	return users, nil
}

func decodeUserList(body io.Reader) ([]UserInfo, error) {
	dec := jsontext.NewDecoder(body)
	for {
		tok, err := dec.ReadToken()
		if err != nil {
			return nil, fmt.Errorf("解码用户列表失败: %w", err)
		}
		if tok.Kind() == '"' && tok.String() == "users" {
			break
		}
	}
	if dec.PeekKind() != '[' {
		return nil, fmt.Errorf(`解码用户列表失败: "users"非数组`)
	}
	// Nil is reserved for HTTP 304; an empty array must revoke all users.
	users := make([]UserInfo, 0)
	if err := json.UnmarshalDecode(dec, &users); err != nil {
		return nil, fmt.Errorf("解码用户列表失败: %w", err)
	}
	return users, nil
}

func (c *NodeClient) getUserListProtobuf(ctx context.Context) ([]UserInfo, error) {
	p := c.endpoint("/v1/server/user")
	r, err := c.Client.R().
		SetContext(ctx).
		SetHeader("If-None-Match", c.userEtag).
		SetHeader("Accept", protobufContentType).
		Get(p)
	if err != nil {
		return nil, fmt.Errorf("访问 %s 失败: %s", path.Join(c.APIHost+p), safeTransportError(err))
	}
	if err := checkHTTPResponse(r, path.Join(c.APIHost+p)); err != nil {
		return nil, err
	}
	if r.StatusCode() == 304 {
		return nil, nil
	}

	message := &serverv1.GetServerUserListResponse{}
	if err := proto.Unmarshal(r.Body(), message); err != nil {
		return nil, fmt.Errorf("解码 Protobuf 用户列表失败: %w", err)
	}
	if err := checkPanelEnvelope(int(message.Code), message.Message, path.Join(c.APIHost+p)); err != nil {
		return nil, err
	}
	if message.Data == nil {
		return nil, fmt.Errorf("用户列表为空")
	}
	users := make([]UserInfo, 0, len(message.Data.Users))
	for _, user := range message.Data.Users {
		if user == nil {
			continue
		}
		users = append(users, UserInfo{
			Id:          int(user.Id),
			Uuid:        user.Uuid,
			SpeedLimit:  int(user.SpeedLimit),
			DeviceLimit: int(user.DeviceLimit),
		})
	}
	c.userEtag = r.Header().Get("ETag")
	return users, nil
}

type ServerPushUserTrafficRequest struct {
	Traffic []UserTraffic `json:"traffic"`
}

type UserTraffic struct {
	UID      int   `json:"uid"`
	Upload   int64 `json:"upload"`
	Download int64 `json:"download"`
}

func (c *NodeClient) ReportUserTraffic(ctx context.Context, userTraffic *[]UserTraffic) error {
	return c.ReportTrafficBatch(ctx, rand.Text(), *userTraffic)
}

// ReportTrafficBatch sends an immutable delta snapshot. The caller retains
// both id and traffic until the panel acknowledges it.
func (c *NodeClient) ReportTrafficBatch(ctx context.Context, id string, traffic []UserTraffic) error {
	if c.ListenerID != "" && c.Outbox != nil {
		return c.Outbox.Save(trafficoutbox.Batch[UserTraffic]{Revision: c.ListenerRevision, ID: id, Listener: c.ListenerID, Protocol: c.NodeType, Traffic: traffic})
	}
	return c.sendTraffic(ctx, id, traffic)
}
func (c *NodeClient) sendTraffic(ctx context.Context, id string, traffic []UserTraffic) error {
	if c.UseProtobuf {
		return c.reportUserTrafficProtobuf(ctx, id, traffic)
	}
	p := c.endpoint("/v1/server/push")
	if traffic == nil {
		traffic = []UserTraffic{}
	}
	req := ServerPushUserTrafficRequest{
		Traffic: traffic,
	}
	r, err := c.Client.R().
		SetContext(ctx).
		SetHeader("Idempotency-Key", id).
		SetBody(req).
		ForceContentType("application/json").
		Post(p)
	if err != nil {
		return fmt.Errorf("访问 %s 失败: %s", path.Join(c.APIHost+p), safeTransportError(err))
	}
	return c.checkTrafficResponse(r, p, id)
}

func (c *NodeClient) reportUserTrafficProtobuf(ctx context.Context, id string, userTraffic []UserTraffic) error {
	p := c.endpoint("/v1/server/push")
	traffic := make([]*serverv1.UserTraffic, 0, len(userTraffic))
	for _, item := range userTraffic {
		traffic = append(traffic, &serverv1.UserTraffic{
			UserId:   int64(item.UID),
			Upload:   item.Upload,
			Download: item.Download,
		})
	}
	request := c.Client.R().SetContext(ctx).SetHeader("Idempotency-Key", id)
	if err := setProtobufRequestBody(request, &serverv1.PushUserTrafficRequest{Traffic: traffic}); err != nil {
		return err
	}
	r, err := request.Post(p)
	if err != nil {
		return fmt.Errorf("访问 %s 失败: %s", path.Join(c.APIHost+p), safeTransportError(err))
	}
	return c.checkTrafficResponse(r, p, id)
}

func (c *NodeClient) ReportNodeOnlineUsers(ctx context.Context, data *[]OnlineUser) error {
	if c.UseProtobuf {
		return c.reportNodeOnlineUsersProtobuf(ctx, data)
	}
	p := c.endpoint("/v1/server/online")
	users := UserOnlineBody{
		Users: *data,
	}
	r, err := c.Client.R().
		SetContext(ctx).
		SetBody(users).
		ForceContentType("application/json").
		Post(p)
	if err != nil {
		return fmt.Errorf("访问 %s 失败: %s", path.Join(c.APIHost+p), safeTransportError(err))
	}
	return checkPanelResponse(r, path.Join(c.APIHost+p))
}

func (c *NodeClient) reportNodeOnlineUsersProtobuf(ctx context.Context, data *[]OnlineUser) error {
	p := c.endpoint("/v1/server/online")
	users := make([]*serverv1.OnlineUser, 0, len(*data))
	for _, item := range *data {
		users = append(users, &serverv1.OnlineUser{UserId: int64(item.UID), Ip: item.IP})
	}
	request := c.Client.R().SetContext(ctx)
	if err := setProtobufRequestBody(request, &serverv1.PushOnlineUsersRequest{Users: users}); err != nil {
		return err
	}
	r, err := request.Post(p)
	if err != nil {
		return fmt.Errorf("访问 %s 失败: %s", path.Join(c.APIHost+p), safeTransportError(err))
	}
	return checkPanelResponse(r, path.Join(c.APIHost+p))
}
