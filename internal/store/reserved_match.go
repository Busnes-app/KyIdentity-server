package store

import (
	"bufio"
	"bytes"
	"compress/gzip"
	_ "embed"
	"slices"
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
	keys := reservedKeysOf(value)
	if keys == nil {
		return nil, errInvalidName
	}
	return keys, nil
}

// reservedKeysOf is reservedKeys of a value that is known to be valid, nil if nothing is in it.
func reservedKeysOf(value string) []string {
	base := nameLetters(value)
	if base == "" {
		return nil
	}
	keys := make([]string, 0, 6)
	for _, v := range []string{base, leetL.Replace(base), leetI.Replace(base)} {
		if len(keys) > 0 && v == base {
			continue
		}
		keys = append(keys, v, lookAlike(v))
	}
	return keys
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
	if _, err := reservedKeys(value); err != nil {
		return nil, err
	}
	return nameKeysOf(value), nil
}

// nameKeysOf is nameKeys of a value that is known to be valid.
func nameKeysOf(value string) []string {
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
	return append(reservedKeysOf(value), lookAlike(nameLetters(asL.String())), lookAlike(nameLetters(asI.String())))
}

// nameReading is a name as matchName compares it.
type nameReading struct {
	whole []string // nameKeys of all of it
	words []markedKey
}

// markedKey is one of the nameKeys of a name and where a word may begin or end in it.
type markedKey struct {
	key  string
	edge []edgeKind // by byte, and one more for the end
}

// edgeKind is how sure it is that a word may begin or end at a place.
type edgeKind uint8

const (
	noEdge     edgeKind = iota
	scriptEdge          // only for a word that is written in two scripts
	openEdge
)

// Stand-ins for what is between words. nameLetters keeps them, and a name has none of its own
// left when they are put in, because partsWords takes them out.
const (
	wordEnd  = '\u2021' // between two words
	partEnd  = '\u2020' // where another word may begin; the parts are read on their own
	partOpen = '\ue000' // the same, with the parts read as one word

	scriptEnd  = '\u203b' // partEnd, as a scriptEdge
	scriptOpen = '\ue001' // partOpen, as a scriptEdge
)

// readName takes a fixed number of passes over value, because one report reads hundreds of names.
func readName(value string) (r nameReading, err error) {
	if r.whole, err = nameKeys(value); err != nil {
		return r, err
	}
	var marked strings.Builder
	lastSingle := false
	for i, word := range strings.FieldsFunc(value, partsWords) {
		// Single letters next to each other may be one word: "A p p l e Refunds".
		single := wordLetters(word) == 1
		if i > 0 && single && lastSingle {
			marked.WriteRune(partEnd)
		} else if i > 0 {
			marked.WriteRune(wordEnd)
		}
		lastSingle = single
		writeParts(&marked, word)
	}
	var keys []string
	for _, v := range []string{marked.String(), openParts.Replace(marked.String())} {
		// The marks can take a name over the limit that value has kept.
		keys = append(keys, nameKeysOf(v)...)
	}
	slices.Sort(keys)
	for _, key := range slices.Compact(keys) {
		r.words = append(r.words, readMarks(key))
	}
	return r, nil
}

var openParts = strings.NewReplacer(string(partEnd), string(partOpen), string(scriptEnd), string(scriptOpen))

func readMarks(key string) (m markedKey) {
	var b strings.Builder
	m.edge = append(make([]edgeKind, 0, len(key)+1), openEdge)
	for _, r := range key {
		at := b.Len()
		switch r {
		case partEnd, partOpen:
			m.edge[at] = openEdge
			continue
		case scriptEnd, scriptOpen:
			m.edge[at] = max(m.edge[at], scriptEdge)
			continue
		case wordEnd:
			m.edge[at] = openEdge
		}
		b.WriteRune(r)
		for len(m.edge) <= b.Len() {
			m.edge = append(m.edge, noEdge)
		}
		if r == wordEnd {
			m.edge[b.Len()] = openEdge
		}
	}
	m.edge[b.Len()] = openEdge
	m.key = b.String()
	return m
}

// hasWord reports whether word is in m from one edge to another. An accent on its last letter
// does not make it another word. A scriptEdge counts if the script changes inside word.
func (m markedKey) hasWord(word string) bool {
	for from := 0; ; from++ {
		i := strings.Index(m.key[from:], word)
		if i < 0 {
			return false
		}
		from += i
		if m.edge[from] == noEdge {
			continue
		}
		least := openEdge
		if slices.Contains(m.edge[from+1:from+len(word)], openEdge) {
			least = scriptEdge
		}
		if m.edge[from] < least {
			continue
		}
		for end := from + len(word); ; {
			if m.edge[end] >= least {
				return true
			}
			r, size := utf8.DecodeRuneInString(m.key[end:])
			if !unicode.IsMark(r) {
				break
			}
			end += size
		}
	}
}

// partsWords reports whether r always stands between two words.
func partsWords(r rune) bool { return !ignorables[r] && !inWord(r) && !signLetter(r) }

func inWord(r rune) bool { return unicode.IsLetter(r) || unicode.IsDigit(r) || unicode.IsMark(r) }

// wordLetters counts the characters of part without accents and invisible ones, of which a name
// can have any number.
func wordLetters(part string) (n int) {
	for _, r := range part {
		if !ignorables[r] && !unicode.IsMark(r) {
			n++
		}
	}
	return n
}

// signLetter reports whether r is a sign that is read as a letter: "|" as an "l".
func signLetter(r rune) bool {
	return !inWord(r) && !unicode.Is(unicode.Dash, r) && r != '.' && r != '_' &&
		strings.ContainsFunc(lookAlike(norm.NFKC.String(string(r))), inWord)
}

// writeParts writes word with a partEnd where another one may begin, which only the letters
// around it tell: "App|e" is one word and "Apple|Refunds" two, and so are "\u0410pple" with a
// Cyrillic A and "Apple" with a Chinese word right after it. So there is one around a sign that
// is read as a letter, at a blank that Unicode calls a letter, and where the script changes. In
// a word that also has Latin letters there is a scriptEnd around each letter of another script,
// because that letter may belong to either side: "Appl\u0435" goes on in Cyrillic. A digit has
// no script and may belong to either side in any word.
func writeParts(to *strings.Builder, word string) {
	const latin, styled, other, sign = 1, 2, 3, 4
	hasLatin := strings.ContainsFunc(word, func(r rune) bool { return unicode.Is(unicode.Latin, r) || styledLatin(r) })
	last := 0 // the kind of the letter before
	var script *unicode.RangeTable
	for _, r := range word {
		kind, edge := last, false
		switch {
		case ignorables[r] && !unicode.IsLetter(r):
			continue
		case ignorables[r] || signLetter(r):
			kind, edge = sign, true
		case unicode.Is(unicode.Latin, r):
			kind = latin
		case styledLatin(r):
			kind = styled
		case unicode.IsLetter(r):
			kind = other
			if script == nil || !unicode.Is(script, r) {
				script, edge = scriptOf(r), true
			}
		case last == sign: // a digit or a mark
			kind = 0
		}
		if edge || last != 0 && kind != last {
			to.WriteRune(partEnd)
		} else if last != 0 && unicode.IsDigit(r) || kind == other && hasLatin && unicode.IsLetter(r) {
			to.WriteRune(scriptEnd)
		}
		to.WriteRune(r)
		last = kind
	}
}

// styledLatin reports whether r is a Latin letter in a style of its own, such as the bold ones
// for mathematics, which Unicode doesn't count as Latin.
func styledLatin(r rune) bool {
	return r > unicode.MaxASCII && unicode.IsLetter(r) && !unicode.Is(unicode.Latin, r) &&
		strings.ContainsFunc(norm.NFKC.String(string(r)), func(r rune) bool { return unicode.Is(unicode.Latin, r) })
}

func scriptOf(r rune) *unicode.RangeTable {
	for _, script := range unicode.Scripts {
		if unicode.Is(script, r) {
			return script
		}
	}
	return nil
}

type reservedRule struct {
	id       string
	keys     []string
	contains bool // anywhere in a name
	words    bool // as a word of a name
	operator bool
}

// reservedNames are refused as the whole name only, so a longer name with one of them stays
// free. They are built in, not staff rules, because staff rules also count on a customer's own
// domain, where "supportteam@" is the customer's business.
const reservedNames = `Amazon, AWS, Amazon Web Services, Netflix, Spotify, Instagram, WhatsApp, YouTube, Gmail, iCloud,
Apple Pay, Apple ID, Apple Store, Meta Business, MetaMask, Outlook, Office 365, OneDrive, LinkedIn, TikTok, Snapchat,
Twitter, Reddit, Discord, Telegram, Dropbox, GitHub, Cloudflare, Hetzner, Twilio, Paddle, OpenAI, ChatGPT, Anthropic,
Nvidia, Samsung, Adobe, Salesforce, DocuSign, Yahoo, Proton Mail, PlayStation, Xbox, Nintendo, Roblox, eBay, Etsy,
Walmart, Costco, Best Buy, AliExpress, Alibaba, Temu, Shopify, Airbnb, Uber, Booking.com, Expedia, American Express,
Amex, Chase Bank, JPMorgan, Bank of America, Wells Fargo, Citibank, Capital One, Goldman Sachs, Barclays, HSBC,
Lloyds Bank, NatWest, Santander, Deutsche Bank, Commerzbank, Sparkasse, BNP Paribas, Revolut, Monzo, Venmo, Cash App,
Zelle, Western Union, MoneyGram, Klarna, Coinbase, Binance, USPS, UPS Store, Royal Mail, Deutsche Post,
Internal Revenue Service, Social Security Administration, Medicare, FBI, Interpol, Europol, Support Team,
Customer Support, Customer Service, Tech Support, Technical Support, IT Support, Help Center, Security Team,
Security Department, Account Security, Billing Team, Billing Department, Fraud Department, Verification Team,
Trust and Safety, System Administrator, Do Not Reply, Mail Delivery System`

// reservedNamePrefix starts the rule ID of one of reservedNames.
const reservedNamePrefix = "name:"

// besideOne is role as it can read beside brand. One key reads every "1" of a name as an "l" or
// every one as an "i", so where "app1e" has its "l", the "1" of "b1lling" is an "l" as well.
func besideOne(brand, role string) []string {
	reads := []string{role}
	if !strings.Contains(brand, "i") {
		reads = append(reads, withOnes(role, 'i', "l")...)
	}
	if !strings.Contains(brand, "l") {
		reads = append(reads, withOnes(role, 'l', "i")...)
	}
	return reads
}

// withOnes is word with to for any of its from.
func withOnes(word string, from byte, to string) []string {
	reads := []string{word}
	for i := range len(word) {
		if word[i] == from {
			for _, read := range reads {
				reads = append(reads, read[:i]+to+read[i+1:])
			}
		}
	}
	return reads
}

var reservedDefaults = func() []reservedRule {
	var rules []reservedRule
	mustKeys := func(word string) []string {
		keys, err := reservedKeys(word)
		if err != nil {
			panic(err)
		}
		return keys
	}
	add := func(id, word string, contains, operator bool) {
		rules = append(rules, reservedRule{id: id, keys: mustKeys(word), contains: contains, operator: operator})
	}
	operatorRoles := strings.Fields("postmaster abuse hostmaster webmaster security info sales support noc marketing usenet news uucp ftp www")
	roles := append(operatorRoles, strings.Fields("help helpdesk admin administrator root billing noreply mailer-daemon legal privacy")...)
	for i, role := range roles {
		add("role:"+role, role, false, i < len(operatorRoles))
	}
	for _, brand := range strings.Fields("microsoft google oracle facebook mastercard paypal stripe fedex krotri zentri busnes kyidentity kysignon kypost kymessage kymessages kycalendar kydrive kynotes kyvault kyguard kypulse kyyard kyverify kysecurity") {
		add("brand:"+brand, brand, true, false)
	}
	// These are in ordinary names ("Appleby", "Visalakshi", "Metallica"), so they count as a word
	// of their own or joined with a role.
	for _, brand := range strings.Fields("meta apple visa") {
		rule := reservedRule{id: "brand:" + brand, keys: mustKeys(brand), words: true}
		for _, role := range roles {
			for _, role := range besideOne(brand, role) {
				rule.keys = append(append(rule.keys, mustKeys(brand+role)...), mustKeys(role+brand)...)
			}
		}
		slices.Sort(rule.keys)
		rule.keys = slices.Compact(rule.keys)
		rules = append(rules, rule)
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
	for _, name := range strings.Split(reservedNames, ",") {
		name = strings.TrimSpace(name)
		add(reservedNamePrefix+nameLetters(name), name, false, false)
	}
	return rules
}()

// matchName reports whether rule reserves a name.
func matchName(name nameReading, rule reservedRule) bool {
	return matchReserved(name.whole, rule) || rule.words && slices.ContainsFunc(rule.keys, func(key string) bool {
		return slices.ContainsFunc(name.words, func(m markedKey) bool { return m.hasWord(key) })
	})
}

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
