import { EMPTY } from 'rxjs';
import { NavigationComponent } from './navigation';

describe('NavigationComponent', () => {
  for (const useNativePause of [true, false]) {
    it(useNativePause ? 'überspringt Wartungsaufrufe im Lesemodus' : 'behält Wartungsaufrufe im Standardbau', () => {
      const methods = ['checkForUpdates', 'reloadUI', 'resetBroadcastState', 'clearDNSCache', 'cleanupHistory'];
      const portapi = jasmine.createSpyObj('PortapiService', methods);
      for (const name of methods) portapi[name].and.returnValue(EMPTY);
      const nav: NavigationComponent = Object.assign(Object.create(NavigationComponent.prototype), {
        useNativePause, portapi, actionIndicator: { httpObserver: () => ({}) },
      });

      const event = new Event('click');
      nav.downloadUpdates(event);
      nav.reloadUI(event);
      nav.resetBroadcastState();
      nav.clearDNSCache(event);
      nav.cleanupHistory(event);

      for (const name of methods) {
        expect(portapi[name]).withContext(name).toHaveBeenCalledTimes(useNativePause ? 0 : 1);
      }
    });
  }
});
