/**
 * mobile/src/screens/HomeScreen.js
 * ----------------------------------------------------------------------------
 * Protection status at a glance:
 *   - guided permission setup (Notification access + alert permission)
 *   - one switch to turn automatic monitoring on/off
 *   - quick local statistics and the latest alerts
 *   - a "test alert" button to check everything works
 * ----------------------------------------------------------------------------
 */
import React, { useCallback, useState } from 'react';
import { Alert, Pressable, RefreshControl, StyleSheet, View, useWindowDimensions } from 'react-native';
import { Badge, Body, Button, Card, EmptyState, Muted, Screen, Title, ToggleRow } from '../components/ui';
import { useApp } from '../context/AppContext';
import * as native from '../native/guardian';
import { analyzeContent } from '../services/analysis';
import { spacing, useTheme } from '../theme';

/** Step – one line of the setup checklist. */
function Step({ done, title, text, action, onPress }) {
  return (
    <View style={styles.step}>
      <Body style={{ fontSize: 20, width: 28 }}>{done ? '✅' : '⬜'}</Body>
      <View style={{ flex: 1 }}>
        <Body style={{ fontWeight: '700' }}>{title}</Body>
        <Muted>{text}</Muted>
        {!done && action ? <Button title={action} variant="secondary" onPress={onPress} style={{ marginTop: 6, alignSelf: 'flex-start' }} /> : null}
      </View>
    </View>
  );
}

export default function HomeScreen({ onOpenHistory }) {
  const t = useTheme();
  const { width } = useWindowDimensions();
  const { settings, permissions, history, auth, syncState, updateSettings, refreshPermissions, runSync } = useApp();
  const [refreshing, setRefreshing] = useState(false);
  const [testing, setTesting] = useState(false);

  const ready = permissions.notificationAccess && permissions.postNotifications;
  const protectedNow = settings.monitoring && permissions.notificationAccess;
  const weekAgo = Date.now() - 7 * 86400000;
  const stats = {
    total: history.length,
    week: history.filter((h) => Date.parse(h.detectedAt) > weekAgo).length,
    high: history.filter((h) => h.level === 'HIGH' || h.level === 'CRITICAL').length,
  };

  /** onRefresh – pull-to-refresh: re-check permissions and sync. */
  const onRefresh = useCallback(async () => {
    setRefreshing(true);
    await refreshPermissions();
    if (auth) await runSync();
    setRefreshing(false);
  }, [refreshPermissions, runSync, auth]);

  /** toggleMonitoring – turning ON first makes sure permissions are granted. */
  const toggleMonitoring = async (on) => {
    if (on && !permissions.notificationAccess) {
      Alert.alert(
        'Notification access needed',
        'To analyse messages automatically, allow "Safety Guardian" in the Notification access list. Content is analysed on this phone only.',
        [{ text: 'Cancel', style: 'cancel' }, { text: 'Open settings', onPress: () => native.openNotificationAccessSettings() }],
      );
      return;
    }
    if (on && !permissions.postNotifications) await native.requestPostNotificationPermission();
    await updateSettings({ monitoring: on });
    refreshPermissions();
  };

  /** runTest – analyses a sample scam text locally and shows a real alert. */
  const runTest = async () => {
    setTesting(true);
    try {
      const r = analyzeContent({ channel: 'sms', sender: '+919800000000', text: 'TEST: Dear customer, your bank account will be blocked today. Update KYC now at http://bank-kyc-update.xyz' });
      const shown = await native.showThreatAlert(1, `🧪 Test alert – ${r.level} risk`, `${r.reasons[0]}\nThis is only a test. Protection is working.`, r.level);
      if (!shown) Alert.alert('Alerts are blocked', 'Allow notifications for Safety Guardian so warnings can appear.', [{ text: 'Cancel' }, { text: 'Allow', onPress: () => native.requestPostNotificationPermission().then(refreshPermissions) }]);
    } finally {
      setTesting(false);
    }
  };

  return (
    <Screen refreshControl={<RefreshControl refreshing={refreshing} onRefresh={onRefresh} />}>
      <Title>{auth ? `Hello, ${auth.user.name.split(' ')[0]}` : 'Safety Guardian'}</Title>

      <Card style={{ borderColor: protectedNow ? '#0aac23' : t.border, borderWidth: 2 }}>
        <Body style={{ fontSize: 18, fontWeight: '800' }}>{protectedNow ? '🛡️ Protection is ON' : '⚠️ Protection is OFF'}</Body>
        <Muted>{protectedNow ? 'New notifications from the apps you selected are checked automatically on this phone.' : 'Turn on automatic monitoring to get real-time warnings.'}</Muted>
        <ToggleRow title="Automatic monitoring" value={settings.monitoring} onValueChange={toggleMonitoring} />
        {settings.monitoring && permissions.notificationAccess && !permissions.listenerConnected ? (
          <Muted>ℹ️ Android has not connected the listener yet. If no alerts appear, turn Notification access off and on again, and exclude the app from battery optimisation.</Muted>
        ) : null}
      </Card>

      {!ready ? (
        <Card>
          <Body style={{ fontWeight: '800', marginBottom: spacing.sm }}>Finish setup</Body>
          <Step done={permissions.notificationAccess} title="1. Allow notification access" text="Lets the app read the text of new notifications from the apps you choose." action="Open settings" onPress={native.openNotificationAccessSettings} />
          <Step done={permissions.postNotifications} title="2. Allow alerts" text="Lets the app show you security warnings." action="Allow" onPress={() => native.requestPostNotificationPermission().then(refreshPermissions)} />
          <Step done={false} title="3. Optional: battery" text="On some phones (Xiaomi, Oppo, Vivo, Samsung) set battery usage to 'Unrestricted' so protection keeps running." action="App settings" onPress={native.openAppSettings} />
        </Card>
      ) : null}

      <View style={[styles.stats, width > 600 && { flexWrap: 'nowrap' }]}>
        {[['Threats found', stats.total], ['Last 7 days', stats.week], ['High / critical', stats.high]].map(([k, v]) => (
          <Card key={k} style={styles.stat}>
            <Muted>{k}</Muted>
            <Body style={{ fontSize: 28, fontWeight: '800' }}>{v}</Body>
          </Card>
        ))}
      </View>

      <Card>
        <View style={styles.rowBetween}>
          <Body style={{ fontWeight: '800' }}>Latest alerts</Body>
          <Pressable onPress={onOpenHistory} accessibilityRole="link"><Body style={{ color: t.primary }}>See all</Body></Pressable>
        </View>
        {history.length === 0 ? (
          <EmptyState icon="✨" title="No threats detected yet" text="Suspicious messages will appear here." />
        ) : (
          history.slice(0, 3).map((h) => (
            <Pressable key={h.id} onPress={onOpenHistory} style={[styles.item, { borderColor: t.border }]}>
              <Badge level={h.level} />
              <Body numberOfLines={2} style={{ marginTop: 4 }}>{h.reasons[0]}</Body>
              <Muted>{h.sourceApp || h.channel} · {new Date(h.detectedAt).toLocaleString()}</Muted>
            </Pressable>
          ))
        )}
      </Card>

      <Card>
        <Body style={{ fontWeight: '800' }}>Dashboard sync</Body>
        {auth ? (
          <>
            <Muted>
              {settings.syncEnabled ? `Signed in as ${auth.user.email}. ${history.filter((h) => !h.synced).length} detections waiting to sync.` : 'Sync is turned off in Settings – nothing leaves this phone.'}
            </Muted>
            {syncState.error ? <Muted style={{ color: t.danger }}>Last sync failed: {syncState.error}</Muted> : null}
            {settings.syncEnabled ? <Button title="Sync now" variant="secondary" loading={syncState.busy} onPress={runSync} style={{ marginTop: spacing.sm }} /> : null}
          </>
        ) : (
          <Muted>Not signed in. Detections stay only on this phone. Create an account in Settings to see them on the web dashboard.</Muted>
        )}
      </Card>

      <Button title="Send a test alert" variant="secondary" onPress={runTest} loading={testing} />
    </Screen>
  );
}

const styles = StyleSheet.create({
  step: { flexDirection: 'row', gap: 8, marginBottom: spacing.md },
  stats: { flexDirection: 'row', flexWrap: 'wrap', gap: spacing.sm },
  stat: { flexGrow: 1, flexBasis: 100 },
  rowBetween: { flexDirection: 'row', justifyContent: 'space-between', alignItems: 'center', marginBottom: spacing.sm },
  item: { borderTopWidth: 1, paddingVertical: spacing.sm },
});
