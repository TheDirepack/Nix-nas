package desiredstate

import (
	"reflect"

	"go.yaml.in/yaml/v3"

	"github.com/TheDirepack/Nix-nas/go/internal/appspec"
)

// Edit changes the YAML of one file to the wanted document. Everything that
// keeps its value keeps its text and its comments. It reports false when the
// text cannot express the change, for example through a common anchor.
func Edit(raw []byte, wanted map[string]any) ([]byte, bool) {
	current, document, err := appspec.ParseWithNode(raw)
	if err != nil {
		return nil, false
	}
	if reflect.DeepEqual(current, wanted) {
		return raw, true
	}
	if err := editNode(document.Content[0], current, wanted); err != nil {
		return nil, false
	}
	edited, err := Encode(document)
	if err != nil {
		return nil, false
	}
	result, err := appspec.Parse(edited)
	return edited, err == nil && reflect.DeepEqual(result, wanted)
}

func editNode(node *yaml.Node, current, wanted any) error {
	if reflect.DeepEqual(current, wanted) {
		return nil
	}
	have, oldMap := current.(object)
	next, nextMap := wanted.(object)
	if oldMap && nextMap && node.Kind == yaml.MappingNode {
		return editMapping(node, have, next)
	}
	items, oldList := current.([]any)
	values, nextList := wanted.([]any)
	if oldList && nextList && node.Kind == yaml.SequenceNode && len(items) == len(node.Content) {
		return editSequence(node, items, values)
	}
	value, err := ValueNode(wanted)
	if err != nil {
		return err
	}
	value.HeadComment, value.LineComment, value.FootComment = node.HeadComment, node.LineComment, node.FootComment
	if value.Kind == yaml.ScalarNode && value.Tag == node.Tag {
		value.Style = node.Style
	}
	*node = *value
	return nil
}

func editMapping(node *yaml.Node, current, wanted object) error {
	var kept []*yaml.Node
	seen := map[string]bool{}
	for i := 0; i+1 < len(node.Content); i += 2 {
		key, child := node.Content[i], node.Content[i+1]
		value, wantedKey := wanted[key.Value]
		if _, known := current[key.Value]; known && !wantedKey {
			continue
		}
		if wantedKey {
			seen[key.Value] = true
			if err := editNode(child, current[key.Value], value); err != nil {
				return err
			}
		}
		kept = append(kept, key, child)
	}
	added := object{}
	for key, value := range wanted {
		if !seen[key] {
			added[key] = value
		}
	}
	addition, err := ValueNode(added)
	if err != nil {
		return err
	}
	if len(kept) == 0 {
		node.Style = 0
	}
	node.Content = append(kept, addition.Content...)
	return nil
}

func editSequence(node *yaml.Node, current, wanted []any) error {
	common := min(len(current), len(wanted))
	for i := range common {
		if err := editNode(node.Content[i], current[i], wanted[i]); err != nil {
			return err
		}
	}
	addition, err := ValueNode(wanted[common:])
	if err != nil {
		return err
	}
	if len(current) == 0 {
		node.Style = 0
	}
	node.Content = append(node.Content[:common:common], addition.Content...)
	return nil
}
