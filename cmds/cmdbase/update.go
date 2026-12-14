package cmdbase

import (
	"fmt"
	"log/slog"

	"github.com/spf13/cobra"

	"github.com/safing/portmaster/base/log"
	"github.com/safing/portmaster/base/notifications"
	"github.com/safing/portmaster/service"
	"github.com/safing/portmaster/service/ui"
	"github.com/safing/portmaster/service/updates"
)

var UpdateCmd = &cobra.Command{
	Use:   "update",
	Short: "Force an update of intelligence data.",
	RunE:  update,
}

func update(cmd *cobra.Command, args []string) error {
	// Finalize config.
	err := SvcConfig.Init()
	if err != nil {
		return fmt.Errorf("internal configuration error: %w", err)
	}
	// Force logging to stdout.
	SvcConfig.LogToStdout = true

	// Start logging.
	_ = log.Start(SvcConfig.LogLevel, SvcConfig.LogToStdout, SvcConfig.LogDir)
	defer log.Shutdown()

	// Software updates are managed by the system image.
	instance := &updateDummyInstance{}
	_, intelUpdateConfig, err := service.MakeUpdateConfigs(SvcConfig)
	if err != nil {
		return fmt.Errorf("init updater config: %w", err)
	}
	intelUpdates, err := updates.New(instance, "Intel Updater", *intelUpdateConfig)
	if err != nil {
		return fmt.Errorf("configure intel updates: %w", err)
	}

	if err := intelUpdates.ForceUpdate(); err != nil {
		slog.Error("intel update failed", "err", err)
		return fmt.Errorf("intel update failed: %w", err)
	}
	return nil
}

type updateDummyInstance struct{}

func (udi *updateDummyInstance) Restart()                                    {}
func (udi *updateDummyInstance) Shutdown()                                   {}
func (udi *updateDummyInstance) Notifications() *notifications.Notifications { return nil }
func (udi *updateDummyInstance) UI() *ui.UI                                  { return nil }
