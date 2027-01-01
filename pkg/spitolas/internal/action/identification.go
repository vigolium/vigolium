// Package action provides web crawling action types and handling.
package action

import (
	"fmt"
)

// How defines the method used for identifying elements on the DOM tree.
type How string

const (
	// HowXPath identifies element by XPath expression
	HowXPath How = "xpath"
	// HowName identifies element by name attribute
	HowName How = "name"
	// HowID identifies element by id attribute
	HowID How = "id"
	// HowTag identifies element by tag name
	HowTag How = "tag"
	// HowText identifies element by link text
	HowText How = "text"
	// HowPartialText identifies element by partial link text
	HowPartialText How = "partialText"
	// HowURL identifies element by URL (for navigation)
	HowURL How = "url"
	// HowLocator identifies an element behind a shadow-root or shadow-hosted
	// frame boundary by an encoded browser.Locator ({hostChain, innerXPath}).
	// Light-DOM elements keep HowXPath; only elements an XPath cannot reach use
	// this. Page.Element resolves the value, so it re-resolves like a selector.
	HowLocator How = "locator"
)

// Identification identifies a specific element using a method and value.
type Identification struct {
	How   How    `json:"how"`
	Value string `json:"value"`
}

// NewIdentification creates a new Identification.
func NewIdentification(how How, value string) *Identification {
	return &Identification{
		How:   how,
		Value: value,
	}
}

// GetHow returns the identification method.
func (i *Identification) GetHow() How {
	return i.How
}

// GetValue returns the identification value.
func (i *Identification) GetValue() string {
	return i.Value
}

// SetValue sets the identification value.
func (i *Identification) SetValue(value string) {
	i.Value = value
}

// String converts Identification to a String.
func (i *Identification) String() string {
	return fmt.Sprintf("%s %s", i.How, i.Value)
}

// Equals checks equality with another Identification.
func (i *Identification) Equals(other *Identification) bool {
	if other == nil {
		return false
	}
	if i == other {
		return true
	}
	return i.How == other.How && i.Value == other.Value
}
