/**
 * mobile/src/config.js
 * ----------------------------------------------------------------------------
 * App configuration.
 *
 * HOW THE APP FINDS THE BACKEND
 * A phone app is not served by the backend (unlike the web dashboard), so it
 * needs ONE base address. All requests then use RELATIVE API paths such as
 * '/api/threats/sync', joined to this base by src/api/client.js:
 *
 *    API_BASE_URL + '/api/threats/sync'
 *
 *  - Android emulator + backend on your computer:  http://10.0.2.2:4000
 *    (10.0.2.2 is the emulator's alias for your computer's localhost)
 *  - Real phone on the same Wi-Fi:                 http://<your-PC-LAN-IP>:4000
 *  - Production:                                   https://<your-app>.onrender.com
 *
 * The user can also change the server address at runtime in Settings > Server.
 * ----------------------------------------------------------------------------
 */

// 👉 Replace with your deployed backend URL before building the release APK.
const PRODUCTION_API_BASE_URL = 'https://YOUR-BACKEND-NAME.onrender.com';
const DEVELOPMENT_API_BASE_URL = 'http://10.0.2.2:4000';

export const API_BASE_URL = __DEV__ ? DEVELOPMENT_API_BASE_URL : PRODUCTION_API_BASE_URL;

export const APP_VERSION = '1.0.0';

/** Request timeout in milliseconds for API calls. */
export const REQUEST_TIMEOUT_MS = 15000;

/** Maximum number of detections kept on the phone. */
export const MAX_LOCAL_HISTORY = 300;

/**
 * Apps whose notifications can be analysed, grouped by channel.
 * The user chooses which groups to monitor in Settings (privacy by design).
 */
export const MONITORED_APPS = {
  sms: {
    label: 'SMS / text messages',
    packages: {
      'com.google.android.apps.messaging': 'Google Messages',
      'com.samsung.android.messaging': 'Samsung Messages',
      'com.android.mms': 'Messages',
      'com.android.messaging': 'Messages',
      'com.oneplus.mms': 'OnePlus Messages',
      'com.truecaller': 'Truecaller',
    },
  },
  whatsapp: {
    label: 'WhatsApp',
    packages: { 'com.whatsapp': 'WhatsApp', 'com.whatsapp.w4b': 'WhatsApp Business' },
  },
  email: {
    label: 'E-mail apps',
    packages: {
      'com.google.android.gm': 'Gmail',
      'com.microsoft.office.outlook': 'Outlook',
      'com.yahoo.mobile.client.android.mail': 'Yahoo Mail',
      'com.samsung.android.email.provider': 'Samsung Email',
    },
  },
  other: {
    label: 'Other chat apps',
    packages: {
      'org.telegram.messenger': 'Telegram',
      'com.facebook.orca': 'Messenger',
      'com.instagram.android': 'Instagram',
      'com.viber.voip': 'Viber',
      'org.thoughtcrime.securesms': 'Signal',
    },
  },
};
