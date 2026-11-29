package chocolatey

import (
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"regexp"
	"strings"
)

// packageIDPattern matches Chocolatey/NuGet package IDs: leading
// alphanumeric, then alphanumerics, dots, dashes, underscores.
var packageIDPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]*$`)

// normalizePackageID lowercases and validates a Chocolatey package ID.
func normalizePackageID(raw string) (string, bool) {
	id := strings.TrimSpace(raw)
	if id == "" || len(id) > 100 || !packageIDPattern.MatchString(id) {
		return "", false
	}
	id = strings.ToLower(id)
	if id == "all" { // choco meta target, not a package
		return "", false
	}
	return id, true
}

// ParseConfigXML parses a FLARE-VM / VM-Packages style package list:
//
//	<config>
//	  <packages>
//	    <package name="7zip.vm"/>
//	  </packages>
//	</config>
//
// Files whose root element is not <config>, that are not well-formed XML
// before the root element, that declare an unsupported character encoding, or
// that carry no <packages> section are silently ignored so unrelated
// config.xml files never produce warnings; this includes a malformed or
// truncated <config> document whose decoder error comes before any <packages>
// section. A truncated or malformed document that already identified itself
// as a package list (a <packages> section directly under <config>) is
// reported as an error.
// UTF-8/UTF-16 byte-order marks and ASCII-compatible single-byte encodings
// are tolerated; invalid byte sequences are replaced, never reported.
func ParseConfigXML(r io.Reader, sourceFile string) ([]Package, error) {
	data, err := io.ReadAll(r)
	if err != nil {
		return nil, err
	}
	decoder := xml.NewDecoder(strings.NewReader(decodeTextBytes(data)))
	decoder.Strict = true
	decoder.CharsetReader = asciiCompatibleCharsetReader

	state := configXMLState{sourceFile: sourceFile}
	for {
		token, err := decoder.Token()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			if !state.sawPackages {
				return nil, nil
			}
			return nil, state.invalidPackageList()
		}
		ignore, err := state.consume(token)
		if err != nil {
			return nil, err
		}
		if ignore {
			return nil, nil
		}
	}
	if !state.sawPackages {
		return nil, nil
	}
	return state.packages, nil
}

type configXMLState struct {
	sourceFile                string
	packages                  []Package
	sawPackages               bool // Only a direct <config><packages> identifies a package list.
	sawRoot                   bool // A later top-level element is an error only for package lists.
	inPackages                bool
	packageDocumentRootClosed bool
	depth                     int
}

func (s *configXMLState) invalidPackageList() error {
	return fmt.Errorf("%s: invalid config.xml package list", s.sourceFile)
}

func (s *configXMLState) consume(token xml.Token) (ignore bool, err error) {
	switch t := token.(type) {
	case xml.StartElement:
		return s.startElement(t)
	case xml.EndElement:
		s.endElement()
	case xml.CharData:
		if s.packageDocumentRootClosed && strings.TrimSpace(string(t)) != "" {
			return false, s.invalidPackageList()
		}
	}
	return false, nil
}

func (s *configXMLState) startElement(element xml.StartElement) (bool, error) {
	s.depth++
	name := strings.ToLower(element.Name.Local)
	if s.depth == 1 {
		if s.sawRoot && s.sawPackages {
			return false, s.invalidPackageList()
		}
		s.sawRoot = true
		return name != "config", nil
	}
	if s.depth == 2 && name == "packages" {
		s.inPackages = true
		s.sawPackages = true
	}
	if s.depth == 3 && s.inPackages && name == "package" {
		s.addPackage(element.Attr)
	}
	return false, nil
}

func (s *configXMLState) addPackage(attrs []xml.Attr) {
	for _, attr := range attrs {
		if strings.EqualFold(attr.Name.Local, "name") {
			if id, ok := normalizePackageID(attr.Value); ok {
				s.packages = append(s.packages, Package{
					Name:       id,
					SourceFile: s.sourceFile,
					SourceType: SourceConfigXML,
					Flags:      []string{FlagUnpinned},
				})
			}
			break
		}
	}
}

func (s *configXMLState) endElement() {
	if s.depth == 2 && s.inPackages {
		s.inPackages = false
	}
	if s.depth == 1 && s.sawPackages {
		s.packageDocumentRootClosed = true
	}
	s.depth--
}

// asciiCompatibleCharsetReader accepts XML encoding declarations that are
// ASCII-compatible (package IDs are ASCII) and passes the already
// UTF-8-sanitized input through unchanged. Any other declared charset makes
// the decoder fail before the root element, so the file is ignored silently.
func asciiCompatibleCharsetReader(charset string, input io.Reader) (io.Reader, error) {
	switch strings.ToLower(strings.TrimSpace(charset)) {
	case "utf-8", "utf8", "us-ascii", "ascii", "utf-16", "utf-16le", "utf-16be",
		"iso-8859-1", "iso8859-1", "latin1", "latin-1", "iso-8859-15", "iso8859-15",
		"windows-1252", "cp1252", "windows-1250", "cp1250", "windows-1251", "cp1251":
		return input, nil
	}
	return nil, fmt.Errorf("unsupported charset")
}
