/**
 * mobile/src/services/headlessTask.js
 * ----------------------------------------------------------------------------
 * Headless JS task "GuardianAnalyzeNotification" (registered in index.js).
 * Started by the native ThreatAnalysisTaskService for every notification the
 * GuardianNotificationListener accepted. Runs even when the app is closed.
 * ----------------------------------------------------------------------------
 */
import { handleNotification } from './analysis';
import { syncPending } from './sync';

/**
 * notificationTask(data)
 * @param {{packageName:string, title:string, text:string, subText?:string, postedAt?:number}} data
 */
export default async function notificationTask(data) {
  try {
    const item = await handleNotification(data);
    if (item) {
      // Best effort: upload metadata now; if offline it is retried later.
      await syncPending().catch(() => {});
    }
  } catch (e) {
    console.warn('[Guardian] notification analysis failed', e);
  }
}
