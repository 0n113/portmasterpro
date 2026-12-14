package control

import (
	"errors"
	"fmt"
	"time"

	"github.com/safing/portmaster/base/notifications"
	"github.com/safing/portmaster/service/mgr"
)

func (c *Control) pause(duration time.Duration) error {
	return c.pauseWithApproval(duration, nil)
}

func (c *Control) pauseWithApproval(duration time.Duration, valid func() bool) (retErr error) {
	if c.instance.IsShuttingDown() {
		if localPause {
			return errors.New("system is shutting down")
		}
		c.mgr.Debug("Cannot pause: system is shutting down")
		return nil
	}

	c.locker.Lock()
	defer c.locker.Unlock()

	defer func() {
		// Eine gescheiterte Übernahme lässt auch bisherige Fehler sichtbar.
		if !localPause || retErr == nil {
			c.updateStatesAndNotify()
		}
		// log error if pause failed
		if retErr != nil {
			c.mgr.Error("Failed to pause: " + retErr.Error())
		}
	}()

	if duration <= 0 {
		return errors.New("invalid pause duration")
	}

	if localPause {
		// Die Bestätigung kann während des Herunterfahrens eingetroffen sein.
		if c.instance.IsShuttingDown() {
			return errors.New("system is shutting down")
		}
		return c.beginLocalPause(duration, valid)
	}

	// Stop resume worker if running and start a new one later.
	c.stopResumeWorker()
	defer func() {
		if retErr == nil {
			// start new resume worker (with new duration) if no error
			c.startResumeWorker(duration)
		}
	}()

	if !c.pauseInfo.Interception {
		if err := c.instance.InterceptionGroup().Stop(); err != nil {
			return err
		}
		c.mgr.Info("interception paused")
		c.pauseInfo.Interception = true
	}

	return nil
}

func (c *Control) resume() error {
	return c.resumeWithApproval(nil)
}

func (c *Control) resumeWithApproval(valid func() bool) error {
	_, err := c.doResume(nil, valid)
	return err
}

// doResume resumes normal operation. If called from a resume worker (wc is
// set), it does nothing and reports superseded if that worker was stopped
// (e.g. replaced by a new pause request) while waiting for the lock.
func (c *Control) doResume(wc *mgr.WorkerCtx, valid func() bool) (superseded bool, retErr error) {
	if c.instance.IsShuttingDown() {
		if localPause {
			return false, errors.New("system is shutting down")
		}
		c.mgr.Debug("Cannot resume: system is shutting down")
		return false, nil
	}

	c.locker.Lock()
	defer c.locker.Unlock()

	if wc != nil && wc.IsDone() {
		return true, nil
	}
	if valid != nil && !valid() {
		return false, errors.New("authorization expired before resuming")
	}
	if localPause && c.instance.IsShuttingDown() {
		return false, errors.New("system is shutting down")
	}

	defer func() {
		if retErr != nil {
			c.updateStatesAndNotifyError("Resume operation failed", retErr)
			c.mgr.Error("Error occurred while resuming: " + retErr.Error())
		} else {
			c.updateStatesAndNotify()
		}
	}()

	c.stopResumeWorker()

	if localPause {
		return false, c.resumeLocalFilter()
	}
	if c.pauseInfo.Interception {
		if err := c.instance.InterceptionGroup().Start(); err != nil {
			return false, err
		}
		c.mgr.Info("interception resumed")
		c.pauseInfo.Interception = false
	}

	return false, nil
}

// stopResumeWorker stops any existing resume worker.
// No thread safety, caller must hold c.locker.
func (c *Control) stopResumeWorker() {
	c.pauseInfo.TillTime = time.Time{}

	if c.resumeWorker != nil {
		c.resumeWorker.Stop()
		c.resumeWorker = nil
	}
}

// startResumeWorker starts a worker that will resume normal operation after the specified duration.
// No thread safety, caller must hold c.locker.
func (c *Control) startResumeWorker(duration time.Duration) {
	// Strip monotonic clock from deadline to force wall-clock comparison.
	// This is critical for VM suspend/resume and system sleep scenarios.
	c.startResumeWorkerAt(time.Now().Round(0).Add(duration))
}

// Anzeige und Timer erhalten dasselbe Ende. Bei lokaler Pause behält
// der Timer die monotone Zeitkomponente. Der Aufrufer hält c.locker.
func (c *Control) startResumeWorkerAt(deadline time.Time) {
	c.pauseInfo.TillTime = deadline.Round(0)

	resumerWorkerFunc := func(wc *mgr.WorkerCtx) error {
		wc.Info(fmt.Sprintf("Scheduling resume in %v", time.Until(deadline)))

		// Timer for the deadline.
		timer := time.NewTimer(time.Until(deadline))
		defer timer.Stop()
		// Periodically check resume time to handle unexpected wall-clock changes.
		ticker := time.NewTicker(15 * time.Second)
		defer ticker.Stop()

		// Wait until duration elapses.
		needToAutoResume := false
		for !needToAutoResume {
			select {
			case <-wc.Ctx().Done():
				return nil
			case <-ticker.C:
				// Check wall-clock time.
				if (localPause && !LocalPauseActive()) || (!localPause && time.Now().Round(0).After(deadline)) {
					needToAutoResume = true
				}
			case <-timer.C:
				needToAutoResume = true
			}
		}

		// Time to resume
		wc.Info("Resuming...")
		superseded, err := c.doResume(wc, nil)
		if superseded {
			wc.Info("Resume canceled, pause was changed meanwhile.")
			return nil
		}
		if err == nil {
			n := &notifications.Notification{
				EventID:      "control:resumed",
				Type:         notifications.Info,
				Title:        "Resumed",
				Message:      "Automatically resumed from pause state",
				ShowOnSystem: true,
				Expires:      time.Now().Add(15 * time.Second).Unix(),
				AvailableActions: []*notifications.Action{
					{
						ID:   "ack",
						Text: "OK",
					},
				},
			}
			notifications.Notify(n)
		}
		return err
	}

	c.resumeWorker = c.mgr.NewWorkerMgr("resumer", resumerWorkerFunc, nil)
	c.resumeWorker.Go()
}

// updateStatesAndNotify updates the paused states and sends notifications accordingly.
// No thread safety, caller must hold c.locker.
func (c *Control) updateStatesAndNotify() {
	// A new pause/resume attempt supersedes the error of a previous one.
	c.deleteErrorNotification()

	if !c.pauseInfo.Interception {
		if c.pauseNotification != nil {
			c.pauseNotification.Delete()
			c.pauseNotification = nil
		}
		return
	}

	title := "Portmaster paused"
	message := fmt.Sprintf("%s until %v", title, c.pauseInfo.TillTime.Format(time.TimeOnly))

	if localPause {
		title = "Firewall pausiert"
		message = "Ungefilterte Verbindungen bis " + c.pauseInfo.TillTime.Format(time.TimeOnly)
		if c.pauseInfo.Disabled {
			title = "Firewall aus"
			message = "Ungefilterte Verbindungen bis zum Einschalten oder Neustart des Firewall-Dienstes."
		}
	}
	info := c.pauseInfo
	c.pauseNotification = &notifications.Notification{
		EventID:      "control:paused",
		Type:         notifications.Warning,
		Title:        title,
		Message:      message,
		ShowOnSystem: false, // TODO: Before enabling, ensure that UI client (Tauri implementation) supports ActionTypeWebhook.
		EventData:    &info,
		AvailableActions: []*notifications.Action{
			{
				Text: "Resume",
				Type: notifications.ActionTypeWebhook,
				Payload: &notifications.ActionTypeWebhookPayload{
					URL:          APIEndpointResume,
					ResultAction: "display",
				},
			},
		},
	}

	if localPause {
		// Wieder einschalten ausschließlich über die bestätigte D-Bus-Aktion.
		c.pauseNotification.AvailableActions = []*notifications.Action{}
		c.pauseNotification.ShowOnSystem = true
	}
	notifications.Notify(c.pauseNotification)
	c.pauseNotification.SyncWithState(c.states)
}

// updateStatesAndNotifyError updates the paused states and sends an error notification.
// No thread safety, caller must hold c.locker.
func (c *Control) updateStatesAndNotifyError(errDescription string, err error) {
	if err == nil {
		return
	}

	if errDescription == "" {
		errDescription = "Error"
	}

	// Error notification. It is tracked separately so that it does not replace
	// (and thereby orphan) the pause notification, which stays valid while the
	// pause state is unchanged.
	c.deleteErrorNotification()
	info := c.pauseInfo
	c.errorNotification = &notifications.Notification{
		EventID:   "control:error",
		Type:      notifications.Error,
		Title:     errDescription,
		Message:   err.Error(),
		EventData: &info,
	}
	if localPause {
		c.errorNotification.Title = "Firewall – Einschalten unvollständig"
		c.errorNotification.Message = "Die Pause ist beendet. Bestehende Verbindungen konnten nicht vollständig bereinigt werden. Bitte erneut einschalten."
		c.errorNotification.ShowOnSystem = true
		c.errorNotification.AvailableActions = []*notifications.Action{}
	}
	notifications.Notify(c.errorNotification)
	c.errorNotification.SyncWithState(c.states)
}

// deleteErrorNotification deletes the error notification, if any.
// No thread safety, caller must hold c.locker.
func (c *Control) deleteErrorNotification() {
	if c.errorNotification != nil {
		c.errorNotification.Delete()
		c.errorNotification = nil
	}
}

func (c *Control) showNotification(title, message string) *notifications.Notification {
	n := &notifications.Notification{
		EventID: "control:status_info",
		Type:    notifications.Info,
		Title:   title,
		Message: message,
	}
	notifications.Notify(n)
	return n
}
