package cli

import (
	"errors"
	"io"
	"slices"
	"strings"

	"github.com/research-common/research-commons/internal/hdkey"
	"github.com/research-common/research-commons/internal/refusal"
	"github.com/research-common/research-commons/internal/wire"
)

// recovery new: make a recovery key as a printed phrase (recoverable-root note §7.2 step 1). The phrase is the one
// secret the tool ever prints, and only to an interactive terminal: the command refuses when standard input or
// standard output is not a terminal, and with --json; it has no option to write the phrase anywhere.

// recoveryAskBack is how many of the phrase's words the holder types back, from the written copy.
const recoveryAskBack = 3

// recoveryClear erases the screen and its scrollback and moves the cursor home (ANSI/xterm), so the phrase is not
// left on the screen once the holder has written it down.
const recoveryClear = "\x1b[H\x1b[2J\x1b[3J"

func init() {
	Register(&Command{Name: "recovery new", Summary: "make a recovery key: show a new 24-word phrase once, at the terminal, and print its commitment; writes nothing",
		NoStoreHint: "drop --store: recovery new reads no store",
		Help: "Generates a recovery key (recoverable-root note §7.1): 256 bits from the system's random source, shown once as a 24-word BIP-39 phrase with the path " +
			RecoveryPath + " (no BIP-39 passphrase) and the key's address, on the terminal only. Write all three down on the same paper: the address signs nothing, and it is what you give as --signer when a recovery is prepared on the machine that holds the store, so that the words are never typed there (if it is lost, commons recovery commitment --show-signer prints it again from the words, on an offline machine). When you press Enter the screen is cleared and you are asked for " +
			itoa(recoveryAskBack) + " of them, by position, from what you wrote (typed with echo off). Then the commitment is printed: hand only it to whoever creates the identity " +
			"(commons identity new --recovery <commitment>). Nothing is written to disk and nothing is kept; if the words you type back do not match, no commitment is printed and the phrase is gone. " +
			"It runs only on an interactive terminal: it refuses (exit 2) when standard input or standard output is redirected, and with --json. " + recoveryNoRecord +
			" The phrase is the only secret the tool ever prints. Keep it apart from the root key's backup, never derive the root from the same phrase, and check it later with commons recovery check.",
		Run: recoveryNewCmd})
}

// recoveryPositions draws n distinct word positions (0-based, of recoveryWords) from r, sorted.
func recoveryPositions(r io.Reader, n int) ([]int, error) {
	var out []int
	b := make([]byte, 1)
	for len(out) < n {
		if _, err := io.ReadFull(r, b); err != nil {
			return nil, err
		}
		if int(b[0]) >= 256-256%recoveryWords { // rejection sampling: no position more likely than another
			continue
		}
		p := int(b[0]) % recoveryWords
		if !slices.Contains(out, p) {
			out = append(out, p)
		}
	}
	slices.Sort(out)
	return out, nil
}

func recoveryNewCmd(c *Ctx) (*Obj, int, error) {
	t, prob := needTerminal(c, true, "recovery new shows the recovery phrase, the one secret the tool prints, and only on a terminal")
	if prob != nil {
		return nil, 0, prob
	}
	entropy := make([]byte, 32)
	defer hdkey.Zero(entropy)
	if _, err := io.ReadFull(recoveryEntropy, entropy); err != nil {
		return nil, 0, failed(errors.New("the random source failed"), "invocation", false, "run the command again")
	}
	phrase, err := hdkey.EntropyToMnemonic(entropy)
	if err != nil {
		return nil, 0, failed(err, "invocation", false, "run the command again")
	}
	k, err := hdkey.DeriveFromMnemonic(phrase, "", recoveryPath)
	if err != nil {
		return nil, 0, failed(err, "invocation", false, "run the command again")
	}
	signer := "0x" + hexOf(k.Address())
	k.Zero()
	words := strings.Fields(phrase)
	positions, err := recoveryPositions(recoveryEntropy, recoveryAskBack)
	if err != nil {
		return nil, 0, failed(errors.New("the random source failed"), "invocation", false, "run the command again")
	}

	var b strings.Builder
	b.WriteString("\nYour recovery phrase (shown once; write it down on paper, in order, and keep it apart from the root key's backup):\n\n")
	for i, w := range words {
		b.WriteString(padLeft(itoa(i+1), 4) + ". " + w)
		if i%4 == 3 {
			b.WriteString("\n")
		} else {
			b.WriteString(strings.Repeat(" ", max(1, 12-len(w))))
		}
	}
	b.WriteString("\nPath: " + RecoveryPath + " (BIP-39, no passphrase). Write the path down with the words.\n")
	// The key's address, on the same screen and for the same paper: a recovery is prepared on the machine that holds
	// the store by naming this address (identity recover --prepare --signer), and the phrase must never be typed
	// there. It is shown here, where the phrase already is, and nowhere else: not on standard output, not in the
	// result. It is not a secret like the words, but beside the identity it says which key recovers it, which the
	// commitment hides until the recovery (recoverable-root note §4), so it is kept with the words.
	b.WriteString("Address: " + signer + "\n  Write the address on the same paper. It cannot sign anything; you give it as --signer when you recover.\n  Keep it with the words and tell nobody: it names the key that recovers the identity.\n\n")
	if err := t.Show(b.String()); err != nil {
		// standard output stopped being a terminal between the check and the write: Show wrote nothing
		return nil, 0, usage("terminal-required", "this needs an interactive terminal", "standard output is not a terminal; nothing was shown or done", "invocation",
			"run the command yourself at a terminal, with neither input nor output redirected", "")
	}
	if _, err := t.ReadLine("Press Enter when the words, the path and the address are written down (the screen is then cleared): "); err != nil {
		t.Show(recoveryClear)
		return nil, 0, failed(errors.New("the terminal closed before the phrase was confirmed"), "terminal", false, "run commons recovery new again; that phrase is discarded")
	}
	t.Show(recoveryClear)
	for _, p := range positions {
		got, err := t.ReadSecret("Word " + itoa(p+1) + " of your written phrase (not shown as you type): ")
		if err != nil {
			return nil, 0, failed(errors.New("the terminal closed before the phrase was confirmed"), "terminal", false, "run commons recovery new again; that phrase is discarded")
		}
		if normalizePhrase(got) != words[p] {
			return nil, 0, &Problem{Slug: "recovery-words-mismatch", Title: "a word typed back does not match", Class: refusal.Policy, Scope: "recovery phrase",
				Detail: "word " + itoa(p+1) + " is not the word shown; no commitment is printed and the phrase is discarded (nothing was written)",
				Next:   "run commons recovery new again and write the new words down carefully; destroy what you wrote for this one", Exit: ExitWrong}
		}
	}
	commitment := wire.KeyCommitment(signer)
	return newObj().set("commitment", refV(commitment)).set("path", textV(RecoveryPath)).set("source", textV("phrase")).
		set("words_checked", intV(recoveryAskBack)).set("written", boolV(false)).
		set("next", textV("hand only this commitment to whoever creates the identity (commons identity new --recovery "+commitment+"); "+
			"check the paper copy later with commons recovery check --identity <identity>, from the backup and not from memory")), ExitOK, nil
}

func padLeft(s string, n int) string {
	if len(s) >= n {
		return s
	}
	return strings.Repeat(" ", n-len(s)) + s
}
