package auth

import (
	_ "embed"
	"strings"
	"sync"
	"unicode"
)

// common-passwords.txt is the NCSC top 100,000 passwords from Have I Been Pwned's Pwned
// Passwords, as redistributed by SecLists (Passwords/Common-Credentials/
// 100k-most-used-passwords-NCSC.txt, MIT; HIBP sets no licence or attribution terms on
// Pwned Passwords). 99,840 lines, 835,538 bytes, SHA-256 c2e5696882c603b76bb67a47ee970897
// e5a76fc4c3f5547abe3d0ca340c576e0. Bundled: nothing about a password ever leaves the server.
//
//go:embed common-passwords.txt
var commonPasswordList string

var commonPasswords = sync.OnceValue(func() map[string]struct{} {
	set := make(map[string]struct{}, 100_000)
	for _, p := range strings.Split(commonPasswordList, "\n") {
		if p = strings.TrimSpace(p); p != "" {
			set[canonPassword(strings.ToLower(p))] = struct{}{}
		}
	}
	return set
})

// productWords are refused inside any password: the first words an attacker tries here.
var productWords = []string{"kyidentity", "zentri"}

// leet folds each common substitution class to one letter, on both the list and the
// candidate, so "P@ssw0rd" meets "password" and "1etmein" meets "letmein".
var leet = strings.NewReplacer("0", "o", "1", "i", "l", "i", "!", "i", "|", "i", "3", "e", "4", "a", "@", "a",
	"5", "s", "$", "s", "7", "t", "+", "t", "8", "b", "9", "g")

func canonPassword(lower string) string { return leet.Replace(lower) }

// ErrGuessable never says which rule matched or names anything but the password itself.
const ErrGuessable = PolicyError("password is too common or too easy to guess; choose a longer, less predictable one")

// commonPassword reports a password that, ignoring case and common character
// substitutions, is on the list, or is a listed password with digits and symbols added
// before or after it ("Summer2024!!"): the 12-character minimum makes those the common
// shapes of a listed password.
func commonPassword(password string) bool {
	lower := strings.ToLower(password)
	set := commonPasswords()
	if _, ok := set[canonPassword(lower)]; ok {
		return true
	}
	// Trimmed both ends, and only the end, so a leading substitution ("1etmein") survives.
	notLetter := func(r rune) bool { return !unicode.IsLetter(r) }
	for _, core := range []string{strings.TrimFunc(lower, notLetter), strings.TrimRightFunc(lower, notLetter)} {
		if _, ok := set[canonPassword(core)]; ok && core != "" {
			return true
		}
	}
	return false
}

// CheckNewPassword is the policy for a password being set: CheckPolicy, and nothing
// containing the product's names or the account's own (the username, the email's local
// part), compared without case, substitutions or separators, so "John.Smith" is found in
// "johnsmith2024!!". Names under four characters are not checked. Existing passwords are
// never re-checked.
func CheckNewPassword(password string, account ...string) error {
	if err := CheckPolicy(password); err != nil {
		return err
	}
	canon := alnum(canonPassword(strings.ToLower(password)))
	for _, w := range append(account, productWords...) {
		w = strings.ToLower(w)
		if at := strings.LastIndexByte(w, '@'); at >= 0 {
			w = w[:at] // the domain is shared by everyone in it
		}
		if w = alnum(canonPassword(w)); len([]rune(w)) >= 4 && strings.Contains(canon, w) {
			return ErrGuessable
		}
	}
	return nil
}

func alnum(s string) string {
	return strings.Map(func(r rune) rune {
		if unicode.IsLetter(r) || unicode.IsDigit(r) {
			return r
		}
		return -1
	}, s)
}
