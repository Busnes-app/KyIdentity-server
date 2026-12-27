package store

import (
	"bufio"
	"bytes"
	"compress/gzip"
	_ "embed"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"golang.org/x/text/cases"
	"golang.org/x/text/unicode/norm"
)

//go:embed reserveddata/confusables.txt.gz
var confusableData []byte

//go:embed reserveddata/DerivedCoreProperties.txt
var ignorableData string

func dataRune(hex string) rune {
	n, err := strconv.ParseUint(hex, 16, 32)
	if err != nil || n > utf8.MaxRune || (n >= 0xd800 && n <= 0xdfff) {
		panic("invalid embedded Unicode data")
	}
	return rune(n)
}

var confusables = func() map[rune]string {
	r, err := gzip.NewReader(bytes.NewReader(confusableData))
	if err != nil {
		panic(err)
	}
	defer r.Close()
	m := make(map[rune]string)
	s := bufio.NewScanner(r)
	for s.Scan() {
		from, to, _ := strings.Cut(s.Text(), ";")
		var value strings.Builder
		for _, hex := range strings.Fields(to) {
			value.WriteRune(dataRune(hex))
		}
		m[dataRune(from)] = value.String()
	}
	if err := s.Err(); err != nil {
		panic(err)
	}
	return m
}()

var ignorables = func() map[rune]bool {
	m := make(map[rune]bool)
	for _, row := range strings.Fields(ignorableData) {
		a, b, rangeRow := strings.Cut(row, "..")
		lo, hi := dataRune(a), dataRune(a)
		if rangeRow {
			hi = dataRune(b)
		}
		for r := lo; r <= hi; r++ {
			m[r] = true
		}
	}
	return m
}()

var leetL = strings.NewReplacer("0", "o", "1", "l", "3", "e", "4", "a", "5", "s", "7", "t", "8", "b")
var leetI = strings.NewReplacer("0", "o", "1", "i", "3", "e", "4", "a", "5", "s", "7", "t", "8", "b")

// hiddenControl is a control character, or one that changes the direction of the text.
func hiddenControl(r rune) bool { return unicode.IsControl(r) || unicode.Is(unicode.Bidi_Control, r) }

// reservedKeys is how a reserved word is compared, and the start of nameKeys.
func reservedKeys(value string) ([]string, error) {
	if len(value) > 512 || !utf8.ValidString(value) || strings.ContainsRune(value, '�') || strings.ContainsFunc(value, hiddenControl) {
		return nil, errInvalidName
	}
	// Bound expansion by the input limit and the pinned Unicode tables. Neither the
	// stored spelling nor the address uniqueness key uses these comparison keys.
	base := nameLetters(value)
	if base == "" {
		return nil, errInvalidName
	}
	keys := make([]string, 0, 6)
	for _, v := range []string{base, leetL.Replace(base), leetI.Replace(base)} {
		if len(keys) > 0 && v == base {
			continue
		}
		keys = append(keys, v, lookAlike(v))
	}
	return keys, nil
}

// nameLetters is value folded, without the characters that don't tell names apart.
func nameLetters(value string) string {
	return strings.Map(func(r rune) rune {
		if ignorables[r] || unicode.IsSpace(r) || unicode.Is(unicode.Dash, r) || r == '.' || r == '_' {
			return -1
		}
		return r
	}, norm.NFKC.String(cases.Fold().String(norm.NFKC.String(value))))
}

// lookAlike is value with each letter as the confusables table writes it.
func lookAlike(value string) string {
	var b strings.Builder
	for _, r := range norm.NFD.String(value) {
		if mapping, ok := confusables[r]; ok {
			b.WriteString(mapping)
		} else {
			b.WriteRune(r)
		}
	}
	return norm.NFD.String(b.String())
}

// nameKeys is reservedKeys for a name to check, which is also read by what its letters look
// like as they are written: a capital and its small letter can look like different ones. What
// looks like an "l" and is none counts as an "i" too. A Latin capital I is an "l" only in a
// word with small letters, or alone in a name with some: "APPIE Ltd" is no "APPLE". A word with
// a letter of another script that looks like none of A to Z is read in its own script: it only
// counts as something that is there, so that "Help" and such a word are not "help" alone.
func nameKeys(value string) ([]string, error) {
	keys, err := reservedKeys(value)
	if err != nil {
		return nil, err
	}
	const otherWord = "\x00" // in no reserved word
	shown := strings.Map(func(r rune) rune {
		if ignorables[r] {
			return -1
		}
		return r
	}, norm.NFD.String(norm.NFKC.String(value)))
	var asL, asI strings.Builder
	anySmall := strings.ContainsFunc(shown, unicode.IsLower)
	for shown != "" {
		end := strings.IndexFunc(shown, func(r rune) bool { return unicode.IsSpace(r) || unicode.IsPunct(r) })
		if end == 0 { // nameLetters decides which of these count
			_, end = utf8.DecodeRuneInString(shown)
			asL.WriteString(shown[:end])
			asI.WriteString(shown[:end])
			shown = shown[end:]
			continue
		}
		if end < 0 {
			end = len(shown)
		}
		word := shown[:end]
		shown = shown[end:]
		small := strings.ContainsFunc(word, unicode.IsLower) || word == "I" && anySmall
		var l, i strings.Builder
		ownScript := false
		for _, r := range word {
			same, ok := confusables[r]
			if !ok || r == 'I' && !small {
				same = leetL.Replace(string(r)) // a digit too, beside such a capital
			}
			ownScript = ownScript || unicode.IsLetter(r) && !unicode.Is(unicode.Latin, r) &&
				strings.ContainsFunc(same, func(r rune) bool { return r > unicode.MaxASCII && unicode.IsLetter(r) })
			l.WriteString(same)
			if same == "l" && r != 'l' {
				same = "i"
			}
			i.WriteString(same)
		}
		if ownScript {
			l.Reset()
			i.Reset()
			l.WriteString(otherWord)
			i.WriteString(otherWord)
		}
		asL.WriteString(l.String())
		asI.WriteString(i.String())
	}
	return append(keys, lookAlike(nameLetters(asL.String())), lookAlike(nameLetters(asI.String()))), nil
}

type reservedRule struct {
	id       string
	keys     []string
	contains bool
	operator bool
}

var reservedDefaults = func() []reservedRule {
	var rules []reservedRule
	add := func(id, word string, contains, operator bool) {
		keys, err := reservedKeys(word)
		if err != nil {
			panic(err)
		}
		rules = append(rules, reservedRule{id, keys, contains, operator})
	}
	operatorRoles := strings.Fields("postmaster abuse hostmaster webmaster security info sales support noc marketing usenet news uucp ftp www")
	roles := append(operatorRoles, strings.Fields("help helpdesk admin administrator root billing noreply mailer-daemon legal privacy")...)
	for i, role := range roles {
		add("role:"+role, role, false, i < len(operatorRoles))
	}
	for _, brand := range strings.Fields("microsoft google oracle meta facebook apple visa mastercard paypal stripe fedex krotri zentri busnes kyidentity kysignon kypost kymessage kymessages kycalendar kydrive kynotes kyvault kyguard kypulse kyyard kyverify kysecurity") {
		add("brand:"+brand, brand, true, false)
	}
	// Exact-only brands still reserve brand/role combinations, without making a
	// short name a substring reservation in unrelated words.
	for _, brand := range strings.Fields("ky ups dhl irs hmrc") {
		add("brand:"+brand, brand, false, false)
		for _, role := range roles {
			add("brand_role:"+brand+":"+role, brand+role, false, false)
			add("role_brand:"+role+":"+brand, role+brand, false, false)
		}
	}
	return rules
}()

func matchReserved(keys []string, rule reservedRule) bool {
	for _, key := range keys {
		for _, reserved := range rule.keys {
			if key == reserved || rule.contains && strings.Contains(key, reserved) {
				return true
			}
		}
	}
	return false
}
