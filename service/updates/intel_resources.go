package updates

import (
	"errors"
	"fmt"
	"io/fs"
)

// Die Ausnahme für automatische Intel-Updates umfasst die von
// Filterlisten und GeoIP verwendeten Dateinamen.
func intelResourceName(name string) bool {
	switch name {
	case "base.dsdl", "intermediate.dsdl", "urgent.dsdl", "index.dsd", "geoipv4.mmdb", "geoipv6.mmdb":
		return true
	default:
		return false
	}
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
	selected := make([]*Artifact, 0, 6)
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
	if len(selected) == 0 {
		return errors.New("no usable Intel resources")
	}
	index.Artifacts = selected
	return nil
}

// Ein früherer Stand kann zusätzliche Dateien im Arbeits- oder
// Rücksetzverzeichnis enthalten. Sie gehören nicht zum aktiven Bestand.
func (u *Updater) managedEntry(entry fs.DirEntry) bool {
	return !u.verifiedIntel || (entry.Type().IsRegular() && (entry.Name() == u.cfg.IndexFile || intelResourceName(entry.Name())))
}
