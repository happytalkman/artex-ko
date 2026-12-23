package guard

import "sync"

// toolAliases maps the drifted spellings an agent registers for its built-in
// tools ("bash") to the official name ("Bash").
var toolAliases sync.Map

// RegisterToolAlias makes calls to alias be judged and recorded as calls to
// tool. The agent runtime hands hooks the name the model used, while the scope
// check, the intercept rules, and the audit log all key on the official name: an
// alias that is not registered here would run unchecked.
func RegisterToolAlias(alias, tool string) { toolAliases.Store(alias, tool) }

func officialToolName(name string) string {
	if tool, ok := toolAliases.Load(name); ok {
		return tool.(string)
	}
	return name
}
