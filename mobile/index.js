/**
 * mobile/index.js
 * ----------------------------------------------------------------------------
 * App entry point.
 *  - registers the main UI component
 *  - registers the HEADLESS JS task that the native NotificationListenerService
 *    starts for every new notification, so analysis also runs while the app
 *    is in the background or closed.
 * ----------------------------------------------------------------------------
 */
import { AppRegistry } from 'react-native';
import App from './App';
import { name as appName } from './app.json';
import notificationTask from './src/services/headlessTask';

AppRegistry.registerComponent(appName, () => App);
AppRegistry.registerHeadlessTask('GuardianAnalyzeNotification', () => notificationTask);
