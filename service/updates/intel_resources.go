package updates

import (
	"errors"
	"fmt"
	"io/fs"
	"slices"
)

// Die Ausnahme für automatische Intel-Updates umfasst die von
// Filterlisten und GeoIP verwendeten Dateinamen.
var intelResourceNames = [...]string{"base.dsdl", "intermediate.dsdl", "urgent.dsdl", "index.dsd", "geoipv4.mmdb", "geoipv6.mmdb"}

func intelResourceName(name string) bool {
	return slices.Contains(intelResourceNames[:], name)
}

// Erst nach der Signaturprüfung auswählen. Der signierte Index bleibt
// auf dem Datenträger unverändert und ist beim nächsten Start prüfbar.
func (u *Updater) selectIntelResources(index *Index) error {
	if !u.verifiedIntel {
		return nil
	}
	if index == nil {
		return ErrNotFound
	}
	selected := make([]*Artifact, 0, len(intelResourceNames))
	seen := make(map[string]bool)
	for _, file := range index.Artifacts {
		if !intelResourceName(file.Filename) || (file.Platform != "" && file.Platform != u.cfg.Platform) {
			continue
		}
		if seen[file.Filename] {
			return fmt.Errorf("duplicate Intel resource %q", file.Filename)
		}
		seen[file.Filename] = true
		file.dataOnly = true
		selected = append(selected, file)
	}
	// Jeder Name ist zugelassen und eindeutig. Nur der vollständige
	// Satz darf den bisherigen Bestand ersetzen.
	if len(selected) != len(intelResourceNames) {
		return errors.New("incomplete Intel resource set")
	}
	index.Artifacts = selected
	return nil
}

// Ein früherer Stand kann zusätzliche Dateien im Arbeits- oder
// Rücksetzverzeichnis enthalten. Sie gehören nicht zum aktiven Bestand.
func (u *Updater) managedEntry(entry fs.DirEntry) bool {
	return !u.verifiedIntel || (entry.Type().IsRegular() && (entry.Name() == u.cfg.IndexFile || intelResourceName(entry.Name())))
}
