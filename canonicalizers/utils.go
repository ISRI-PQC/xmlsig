package canonicalizers

import (
	"sort"
	"strings"

	"github.com/isri-pqc/go-xmlsig/etreeutils"
	"github.com/beevik/etree"
)

// TransformExcC14n transforms the passed element into xml-exc-c14n form with default context.
func TransformExcC14n(el *etree.Element, inclusiveNamespacesPrefixList string, comments bool) error {
	return TransformExcC14nWithContext(etreeutils.DefaultNSContext, el, inclusiveNamespacesPrefixList, comments)
}

// TransformExcC14nWithContext transforms the passed element into xml-exc-c14n form with specified root context.
func TransformExcC14nWithContext(ctx etreeutils.NSContext, el *etree.Element, inclusiveNamespacesPrefixList string, comments bool) error {
	prefixes := strings.Fields(inclusiveNamespacesPrefixList)
	prefixSet := make(map[string]struct{}, len(prefixes))

	for _, prefix := range prefixes {
		prefixSet[prefix] = struct{}{}
	}

	err := transformExcC14n(ctx, etreeutils.DefaultNSContext, el, prefixSet, comments)
	if err != nil {
		return err
	}

	return nil
}

func transformExcC14n(ctx, declared etreeutils.NSContext, el *etree.Element, inclusiveNamespaces map[string]struct{}, comments bool) error {
	scope, err := ctx.SubContext(el)
	if err != nil {
		return err
	}

	visiblyUtilizedPrefixes := map[string]struct{}{
		el.Space: {},
	}

	filteredAttrs := []etree.Attr{}

	// Filter out all namespace declarations
	for _, attr := range el.Attr {
		switch {
		case attr.Space == etreeutils.XmlnsPrefix:
			if _, ok := inclusiveNamespaces[attr.Key]; ok {
				visiblyUtilizedPrefixes[attr.Key] = struct{}{}
			}

		case attr.Space == etreeutils.DefaultPrefix && attr.Key == etreeutils.XmlnsPrefix:
			if _, ok := inclusiveNamespaces[etreeutils.DefaultPrefix]; ok {
				visiblyUtilizedPrefixes[etreeutils.DefaultPrefix] = struct{}{}
			}

		default:
			if attr.Space != etreeutils.DefaultPrefix {
				visiblyUtilizedPrefixes[attr.Space] = struct{}{}
			}

			filteredAttrs = append(filteredAttrs, attr)
		}
	}

	el.Attr = filteredAttrs

	declared = declared.Copy()

	// Declare all visibly utilized prefixes that are in-scope but haven't
	// been declared in the canonicalized form yet. These might have been
	// declared on this element but then filtered out above, or they might
	// have been declared on an ancestor (before canonicalization) which
	// didn't visibly utilize and thus had them removed.
	for prefix := range visiblyUtilizedPrefixes {
		// Skip redundant declarations - they have to already have the same
		// value.
		if declaredNamespace, ok := declared.Prefixes[prefix]; ok {
			if value, ok := scope.Prefixes[prefix]; ok && declaredNamespace == value {
				continue
			}
		}

		namespace, err := scope.LookupPrefix(prefix)
		if err != nil {
			return err
		}

		el.Attr = append(el.Attr, declared.Declare(prefix, namespace))
	}

	sort.Sort(etreeutils.NewSortedAttrs(scope, el.Attr))

	// Strip PIs unconditionally and comments for the no-comments variants;
	// the C14N 1.0 exclusive spec drops PIs from the canonical form in all
	// algorithm variants.
	c := 0
	for c < len(el.Child) {
		switch el.Child[c].(type) {
		case *etree.ProcInst:
			el.RemoveChildAt(c)
		case *etree.Comment:
			if !comments {
				el.RemoveChildAt(c)
			} else {
				c++
			}
		default:
			c++
		}
	}

	// Transform child elements
	for _, child := range el.ChildElements() {
		err := transformExcC14n(scope, declared, child, inclusiveNamespaces, comments)
		if err != nil {
			return err
		}
	}

	return nil
}
