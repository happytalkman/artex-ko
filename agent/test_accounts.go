package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/totp"
	actool "github.com/Autumn-27/norma/tool"
)

// Signing in with a configured account and a one-time password follows Shannon
// (https://github.com/KeygraphHQ/shannon, AGPL-3.0). Only the idea was taken.

// listTestAccounts tells an agent which accounts exist, without any secret.
func (t *ToolSet) listTestAccounts() actool.CoreTool {
	return readTool("list_test_accounts",
		"列出用户为本任务登记的【测试账号】(id/名称/用户名/登录地址/备注/是否有密码/是否有 TOTP)，不含密码。目标需要登录时先查这里；登记了两个以上不同权限的账号时，应据此安排越权(IDOR/BOLA/权限提升)对照测试。",
		obj(map[string]any{}),
		func(context.Context, json.RawMessage) (actool.Result, error) {
			if t.ts == nil {
				return actool.Errorf("list_test_accounts 需要任务上下文"), nil
			}
			accounts, err := t.ts.TestAccounts()
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return jsonResult(map[string]any{"accounts": accounts})
		})
}

// getTestAccount hands a worker what it needs to sign in. The TOTP secret is
// never returned, only the code valid right now.
func (t *ToolSet) getTestAccount() actool.CoreTool {
	return readTool("get_test_account",
		"取一个测试账号用于登录：返回用户名、密码，以及(如已登记)当前有效的 TOTP 一次性验证码 totp_code 与剩余秒数 totp_seconds_left；剩余不足 5 秒时请用 totp_next_code。验证码会过期，提交前再取。仅可用于本任务授权范围内的目标；不要修改该账号的密码或两步验证，也不要把密码、验证码写进漏洞/事实/报告，引用账号时只写名称。",
		obj(map[string]any{"account_id": idp("测试账号 id(取自 list_test_accounts)")}, "account_id"),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				ID json.RawMessage `json:"account_id"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			if t.ts == nil {
				return actool.Errorf("get_test_account 需要任务上下文"), nil
			}
			accounts, err := t.ts.TestAccounts()
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			id := pid(a.ID)
			for _, acc := range accounts {
				if acc.ID == id {
					return testAccountResult(acc, time.Now())
				}
			}
			return actool.Errorf(fmt.Sprintf("本任务没有测试账号 #%d；请先调用 list_test_accounts", id)), nil
		})
}

func testAccountResult(acc *db.TestAccount, now time.Time) (actool.Result, error) {
	out := map[string]any{"id": acc.ID, "name": acc.Name, "username": acc.Username, "password": acc.Password,
		"login_url": acc.LoginURL, "note": acc.Note}
	if acc.TOTP != "" {
		key, err := totp.Parse(acc.TOTP)
		if err != nil {
			return actool.Errorf(err.Error()), nil
		}
		code, left := key.Code(now)
		next, _ := key.Code(now.Add(left))
		out["totp_code"], out["totp_seconds_left"], out["totp_next_code"] = code, int(left.Seconds()), next
	}
	return jsonResult(out)
}
