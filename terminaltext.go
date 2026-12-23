package goclilogin

import (
	"strings"

	"github.com/datapointchris/gotermboard/terminalcontrol"
)

// lineBreaksAsSpaces turns the two controls terminalcontrol.Strip keeps into
// spaces. Either one would start a new line or column in what is printed.
var lineBreaksAsSpaces = strings.NewReplacer("\n", " ", "\t", " ")

// onTerminalLine is text as one line that a terminal only displays. A provider
// or an API writes some of what this package prints. An escape sequence in it
// could set the clipboard or hide a line, and a newline could fake one, such
// as a second issuer. The values themselves keep what was sent, so this is
// called where text is written out and nowhere earlier.
func onTerminalLine(text string) string {
	return lineBreaksAsSpaces.Replace(terminalcontrol.Strip(text))
}
