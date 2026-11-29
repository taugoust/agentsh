package policy

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"

	"gopkg.in/yaml.v3"
)

// maxExtendsDepth is the longest allowed chain of extends.
const maxExtendsDepth = 8

// PolicyNames is a list of policy names. In YAML it can be a single name or a list.
type PolicyNames []string

func (n *PolicyNames) UnmarshalYAML(value *yaml.Node) error {
	switch value.Kind {
	case yaml.ScalarNode:
		if value.Tag == "!!null" {
			*n = nil
			return nil
		}
		*n = PolicyNames{value.Value}
		return nil
	case yaml.SequenceNode:
		var names []string
		if err := value.Decode(&names); err != nil {
			return err
		}
		*n = names
		return nil
	default:
		return fmt.Errorf("extends must be a policy name or a list of policy names")
	}
}

// inheritedRuleCounts is how many rules at the start of each list came from
// base policies. Project overlay rules go after them.
type inheritedRuleCounts struct {
	file, network, command, unix, signal int
}

// ReadFunc reads a policy file. Callers do their manifest and signature checks
// here. It is called for the policy and for each of its bases.
type ReadFunc func(path string) ([]byte, error)

// LoadFile loads the policy at path. Bases named in extends are looked up in the
// same directory and read with read, so they get the same checks.
func LoadFile(path string, read ReadFunc) (*Policy, error) {
	data, err := read(path)
	if err != nil {
		return nil, err
	}
	top, err := parsePolicyLayer(data)
	if err != nil {
		return nil, err
	}
	p := top.policy
	if len(p.Extends) > 0 {
		r := &extendsResolver{
			dir:    filepath.Dir(path),
			read:   read,
			done:   map[string]bool{},
			layers: map[string]*policyLayer{},
		}
		top.name = policyNameFromPath(path)
		if err := r.visit(
			top,
			[]extendsFrame{{name: top.name, path: filepath.Clean(path)}},
		); err != nil {
			return nil, err
		}
		if p, err = mergeLayers(r.order); err != nil {
			return nil, err
		}
	}
	if err := p.Validate(); err != nil {
		return nil, fmt.Errorf("validate policy: %w", err)
	}
	return p, nil
}

// policyLayer is one policy file in an extends chain.
type policyLayer struct {
	name   string
	policy *Policy
	keys   map[string]bool // top-level YAML keys present in the file
	// rules holds each rule list as flattened YAML mappings, so overrides can
	// tell which fields a rule sets.
	rules map[string][]*yaml.Node
	bases map[*policyLayer]bool // every policy this one extends, directly or not
}

// set reports whether the file sets the top-level section key.
func (l *policyLayer) set(key string, value any) bool {
	return l.keys[key] || !reflect.ValueOf(value).IsZero()
}

func parsePolicyLayer(b []byte) (*policyLayer, error) {
	dec := yaml.NewDecoder(bytes.NewReader(b))
	dec.KnownFields(true)
	var p Policy
	if err := dec.Decode(&p); err != nil {
		return nil, fmt.Errorf("parse policy: %w", err)
	}
	var doc yaml.Node
	if err := yaml.Unmarshal(b, &doc); err != nil {
		return nil, fmt.Errorf("parse policy: %w", err)
	}
	keys := map[string]bool{}
	rules := map[string][]*yaml.Node{}
	if len(doc.Content) == 1 && doc.Content[0].Kind == yaml.MappingNode {
		m := doc.Content[0]
		for i := 0; i+1 < len(m.Content); i += 2 {
			key, v := m.Content[i].Value, m.Content[i+1]
			keys[key] = true
			if !slices.Contains(ruleFamilies, key) {
				continue
			}
			for v.Kind == yaml.AliasNode {
				v = v.Alias
			}
			if v.Kind != yaml.SequenceNode {
				continue
			}
			for _, item := range v.Content {
				flat, err := flatMapping(item)
				if err != nil {
					return nil, fmt.Errorf("parse policy: %s: %w", key, err)
				}
				rules[key] = append(rules[key], flat)
			}
		}
	}
	return &policyLayer{
		policy: &p,
		keys:   keys,
		rules:  rules,
		bases:  map[*policyLayer]bool{},
	}, nil
}

func policyNameFromPath(path string) string {
	base := filepath.Base(path)
	for _, ext := range []string{".yaml", ".yml"} {
		if strings.HasSuffix(base, ext) {
			return strings.TrimSuffix(base, ext)
		}
	}
	return base
}

type extendsFrame struct{ name, path string }

// extendsResolver loads the bases depth-first and puts them in order: each base
// comes before the policies that extend it, bases keep their listed order, and a
// base that appears twice is only kept the first time.
type extendsResolver struct {
	dir    string
	read   ReadFunc
	done   map[string]bool // resolved paths already in order
	layers map[string]*policyLayer
	order  []*policyLayer
}

func (r *extendsResolver) visit(layer *policyLayer, stack []extendsFrame) error {
	for _, baseName := range layer.policy.Extends {
		prefix := fmt.Sprintf("policy %q extends %q", layer.name, baseName)
		path, err := ResolvePolicyPath(r.dir, baseName)
		if err != nil {
			return fmt.Errorf("%s: %w", prefix, err)
		}
		path = filepath.Clean(path)
		for i, f := range stack {
			if f.path == path {
				chain := make([]string, 0, len(stack)-i+1)
				for _, f := range stack[i:] {
					chain = append(chain, f.name)
				}
				return fmt.Errorf(
					"policy extends cycle: %s -> %s",
					strings.Join(chain, " -> "),
					baseName,
				)
			}
		}
		if r.done[path] {
			layer.addBase(r.layers[path])
			continue
		}
		if len(stack) > maxExtendsDepth {
			return fmt.Errorf("%s: policy extends depth exceeds %d", prefix, maxExtendsDepth)
		}
		data, err := r.read(path)
		if err != nil {
			return fmt.Errorf("%s: %w", prefix, err)
		}
		base, err := parsePolicyLayer(data)
		if err != nil {
			return fmt.Errorf("%s: %w", prefix, err)
		}
		base.name = baseName
		if err := r.visit(
			base,
			append(stack, extendsFrame{name: baseName, path: path}),
		); err != nil {
			return err
		}
		layer.addBase(base)
	}
	path := stack[len(stack)-1].path
	r.done[path] = true
	r.layers[path] = layer
	r.order = append(r.order, layer)
	return nil
}

func (l *policyLayer) addBase(base *policyLayer) {
	l.bases[base] = true
	for b := range base.bases {
		l.bases[b] = true
	}
}

// ruleFamilies are the rule lists that are merged by rule name.
var ruleFamilies = []string{
	"file_rules",
	"network_rules",
	"command_rules",
	"unix_socket_rules",
	"registry_rules",
	"signal_rules",
	"dns_redirects",
	"connect_redirects",
	"http_services",
}

// mergeLayers merges the ordered layers. The last one is the policy itself.
// Rule lists are joined in order. A rule with the same name as one from a base
// replaces it in place and inherits the fields it doesn't set, and
// `disabled: true` removes it. A section set by a later layer replaces an
// earlier one. Map keys must be unique across layers.
func mergeLayers(layers []*policyLayer) (*Policy, error) {
	out := &Policy{}
	names := map[string]map[string]string{}
	rules := map[string][]namedRule{}
	added := map[string]int{}
	for i, l := range layers {
		p := l.policy
		final := i == len(layers)-1

		for _, family := range ruleFamilies {
			var err error
			if rules[family], added[family], err = mergeRuleList(
				family,
				rules[family],
				l,
				final,
			); err != nil {
				return nil, err
			}
		}

		var err error
		out.Metadata = append(out.Metadata, p.Metadata...)
		out.PackageRules = append(out.PackageRules, p.PackageRules...)

		if out.EnvInject, err = mergeMap(
			names,
			"env_inject",
			l.name,
			out.EnvInject,
			p.EnvInject,
		); err != nil {
			return nil, err
		}
		if out.Providers, err = mergeMap(
			names,
			"providers",
			l.name,
			out.Providers,
			p.Providers,
		); err != nil {
			return nil, err
		}
		if out.ProcessContexts, err = mergeMap(
			names,
			"process_contexts",
			l.name,
			out.ProcessContexts,
			p.ProcessContexts,
		); err != nil {
			return nil, err
		}
		if out.ProcessIdentities, err = mergeMap(
			names,
			"process_identities",
			l.name,
			out.ProcessIdentities,
			p.ProcessIdentities,
		); err != nil {
			return nil, err
		}

		replace(l, "resource_limits", &out.ResourceLimits, p.ResourceLimits)
		replace(l, "env_policy", &out.EnvPolicy, p.EnvPolicy)
		replace(l, "direnv", &out.Direnv, p.Direnv)
		replace(l, "audit", &out.Audit, p.Audit)
		replace(l, "mcp_rules", &out.MCPRules, p.MCPRules)
		replace(l, "transparent_commands", &out.TransparentCommands, p.TransparentCommands)
		replace(l, "services", &out.Services, p.Services)
		replace(l, "db_services", &out.DBServices, p.DBServices)
		replace(l, "database_rules", &out.DatabaseRules, p.DatabaseRules)
		replace(
			l,
			"database_connection_rules",
			&out.DatabaseConnectionRules,
			p.DatabaseConnectionRules,
		)
		replace(l, "policies", &out.Policies, p.Policies)
	}

	decoders := map[string]any{
		"file_rules":        &out.FileRules,
		"network_rules":     &out.NetworkRules,
		"command_rules":     &out.CommandRules,
		"unix_socket_rules": &out.UnixRules,
		"registry_rules":    &out.RegistryRules,
		"signal_rules":      &out.SignalRules,
		"dns_redirects":     &out.DnsRedirectRules,
		"connect_redirects": &out.ConnectRedirectRules,
		"http_services":     &out.HTTPServices,
	}
	for _, family := range ruleFamilies {
		list := rules[family]
		if len(list) == 0 {
			continue
		}
		seq := &yaml.Node{Kind: yaml.SequenceNode, Tag: "!!seq"}
		for _, r := range list {
			seq.Content = append(seq.Content, r.node)
		}
		if err := seq.Decode(decoders[family]); err != nil {
			return nil, fmt.Errorf("policy %q: %s: %w", layers[len(layers)-1].name, family, err)
		}
	}
	inherited := func(family string) int { return len(rules[family]) - added[family] }
	out.inherited = inheritedRuleCounts{
		file:    inherited("file_rules"),
		network: inherited("network_rules"),
		command: inherited("command_rules"),
		unix:    inherited("unix_socket_rules"),
		signal:  inherited("signal_rules"),
	}

	top := layers[len(layers)-1].policy
	out.Version = top.Version
	out.Name = top.Name
	out.Description = top.Description
	out.Extends = top.Extends
	return out, nil
}

func replace[T any](l *policyLayer, key string, dst *T, src T) {
	if l.set(key, src) {
		*dst = src
	}
}

// namedRule is a rule in a merged rule list, kept as YAML so that an override
// can tell which fields it sets.
type namedRule struct {
	name  string
	owner *policyLayer
	node  *yaml.Node
}

// mergeRuleList adds the family's rules from layer l to list. It also returns
// how many rules it appended at the end, as opposed to replacing a base rule.
func mergeRuleList(
	family string,
	list []namedRule,
	l *policyLayer,
	final bool,
) ([]namedRule, int, error) {
	appended := 0
	for _, node := range l.rules[family] {
		if !final {
			// A base's boundary only counts when the base is selected directly.
			node = withoutKeys(node, "project_overlay_boundary")
		}
		name := mappingScalar(node, "name")
		disabled := false
		if v := mappingValue(node, "disabled"); v != nil {
			if err := v.Decode(&disabled); err != nil {
				return nil, 0, fmt.Errorf(
					"policy %q: %s rule %q: disabled: %w",
					l.name,
					family,
					name,
					err,
				)
			}
			node = withoutKeys(node, "disabled")
		}

		i := -1
		if name != "" {
			i = slices.IndexFunc(list, func(r namedRule) bool { return r.name == name })
		}
		if i >= 0 && list[i].owner != l && !l.bases[list[i].owner] {
			return nil, 0, fmt.Errorf(
				"policy %q: %s rule %q is already defined by policy %q, which it doesn't extend",
				l.name,
				family,
				name,
				list[i].owner.name,
			)
		}
		if i < 0 || list[i].owner == l {
			if disabled {
				return nil, 0, fmt.Errorf(
					"policy %q: %s rule %q is disabled but no base policy defines it",
					l.name,
					family,
					name,
				)
			}
			list = append(list, namedRule{name: name, owner: l, node: node})
			appended++
			continue
		}
		if disabled {
			list = slices.Delete(list, i, i+1)
			continue
		}
		list[i] = namedRule{name: name, owner: l, node: overrideMapping(list[i].node, node)}
	}
	return list, appended, nil
}

// overrideMapping returns base with the keys of override replacing its own.
func overrideMapping(base, override *yaml.Node) *yaml.Node {
	out := &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}
	for i := 0; i+1 < len(base.Content); i += 2 {
		if mappingValue(override, base.Content[i].Value) == nil {
			out.Content = append(out.Content, base.Content[i], base.Content[i+1])
		}
	}
	out.Content = append(out.Content, override.Content...)
	return out
}

// flatMapping resolves aliases and `<<` merge keys in a mapping node, so each
// key it sets appears once. Explicit keys win over merged ones, and earlier
// merged mappings win over later ones.
func flatMapping(n *yaml.Node) (*yaml.Node, error) {
	for n.Kind == yaml.AliasNode {
		n = n.Alias
	}
	if n.Kind != yaml.MappingNode {
		return nil, fmt.Errorf("line %d: rule must be a mapping", n.Line)
	}
	out := &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map", Line: n.Line, Column: n.Column}
	var merges []*yaml.Node
	for i := 0; i+1 < len(n.Content); i += 2 {
		k, v := n.Content[i], n.Content[i+1]
		if k.Kind == yaml.ScalarNode && k.Value == "<<" && k.ShortTag() == "!!merge" {
			for v.Kind == yaml.AliasNode {
				v = v.Alias
			}
			if v.Kind == yaml.SequenceNode {
				merges = append(merges, v.Content...)
			} else {
				merges = append(merges, v)
			}
			continue
		}
		out.Content = append(out.Content, k, v)
	}
	for _, m := range merges {
		flat, err := flatMapping(m)
		if err != nil {
			return nil, err
		}
		for i := 0; i+1 < len(flat.Content); i += 2 {
			if mappingValue(out, flat.Content[i].Value) == nil {
				out.Content = append(out.Content, flat.Content[i], flat.Content[i+1])
			}
		}
	}
	return out, nil
}

func mappingValue(m *yaml.Node, key string) *yaml.Node {
	for i := 0; i+1 < len(m.Content); i += 2 {
		if m.Content[i].Value == key {
			return m.Content[i+1]
		}
	}
	return nil
}

func mappingScalar(m *yaml.Node, key string) string {
	v := mappingValue(m, key)
	for v != nil && v.Kind == yaml.AliasNode {
		v = v.Alias
	}
	if v == nil || v.Kind != yaml.ScalarNode {
		return ""
	}
	return v.Value
}

func withoutKeys(m *yaml.Node, keys ...string) *yaml.Node {
	out := &yaml.Node{Kind: m.Kind, Tag: m.Tag, Line: m.Line, Column: m.Column}
	for i := 0; i+1 < len(m.Content); i += 2 {
		if !slices.Contains(keys, m.Content[i].Value) {
			out.Content = append(out.Content, m.Content[i], m.Content[i+1])
		}
	}
	return out
}

func mergeMap[V any](
	names map[string]map[string]string,
	section, owner string,
	dst, src map[string]V,
) (map[string]V, error) {
	if len(src) == 0 {
		return dst, nil
	}
	defined := names[section]
	if defined == nil {
		defined = map[string]string{}
		names[section] = defined
	}
	if dst == nil {
		dst = make(map[string]V, len(src))
	}
	for k, v := range src {
		if prev, ok := defined[k]; ok {
			return nil, fmt.Errorf(
				"policy %q: %s key %q is already defined by base policy %q",
				owner,
				section,
				k,
				prev,
			)
		}
		defined[k] = owner
		dst[k] = v
	}
	return dst, nil
}

// LoadFromFile loads the policy at path and its bases without extra checks.
func LoadFromFile(path string) (*Policy, error) {
	return LoadFile(path, readPolicyFile)
}

func readPolicyFile(path string) ([]byte, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read policy: %w", err)
	}
	return b, nil
}
