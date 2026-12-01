package safety

import "testing"

func TestDestructiveAndLogout(t *testing.T) {
	for _, s := range []string{"Log out", "/signout", "Sign Out", "log-off", "/account/delete", "Delete item", "Remove", "/x/remove", "Deactivate account", "unsubscribe", "close_account", "Cancel account"} {
		if !IsDestructiveName(s) {
			t.Errorf("%q should be destructive", s)
		}
	}
	for _, s := range []string{"Next", "/products", "Search", "unremovable", "Settings"} {
		if IsDestructiveName(s) {
			t.Errorf("%q should not be destructive", s)
		}
	}
	// Commit actions are destructive; the navigation that leads to them is not.
	for _, s := range []string{"Pay now", "pay", "/billing/pay", "Place order", "Place your order", "Buy now", "Purchase",
		"Confirm payment", "Complete purchase", "Transfer funds", "Wire transfer", "Send money", "Send invitation",
		"Invite", "Approve", "Publish"} {
		if !IsDestructiveName(s) {
			t.Errorf("%q should be destructive (an irreversible commit)", s)
		}
	}
	for _, s := range []string{"Checkout", "/cart", "Payment methods", "/payments/history", "Send", "Invitations", "Unpublish", "Approved items", "Paypal"} {
		if IsDestructiveName(s) {
			t.Errorf("%q should not be destructive (navigation, not a commit)", s)
		}
	}
	if !IsLogoutName("Sign out") || IsLogoutName("Delete") {
		t.Error("logout subset wrong")
	}
	if got := JSRegexLiteral(`a/b`); got != `/a\/b/i` {
		t.Errorf("JSRegexLiteral = %s", got)
	}
}

func TestURLSubject(t *testing.T) {
	for _, tc := range []struct {
		name string
		raw  string
		want string
	}{
		{"path only", "https://a.test/account/logout", "/account/logout"},
		{"percent-encoded query is decoded", "https://a.test/x?action=log%6Fut", "/x?action=logout"},
		{"plus in a query reads as a space", "https://a.test/x?action=sign+out&id=7", "/x?action=sign out&id=7"},
		{"fragment route is kept", "https://a.test/#/logout", "/#/logout"},
		{"undecodable query is kept raw", "https://a.test/p?q=%zz", "/p?q=%zz"},
		{"unparseable input is returned unchanged", "::not a url::", "::not a url::"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := URLSubject(tc.raw); got != tc.want {
				t.Errorf("URLSubject(%q) = %q, want %q", tc.raw, got, tc.want)
			}
		})
	}

	if !DestructiveNameRe.MatchString(URLSubject("https://a.test/x?do=delete&id=7")) {
		t.Error("a destructive query value should read as destructive")
	}
	if DestructiveNameRe.MatchString(URLSubject("https://a.test/products?id=1")) {
		t.Error("a plain product link should not read as destructive")
	}
}
