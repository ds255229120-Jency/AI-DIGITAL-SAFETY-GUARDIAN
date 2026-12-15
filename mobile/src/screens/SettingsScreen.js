/**
 * mobile/src/screens/SettingsScreen.js
 * ----------------------------------------------------------------------------
 * Module 9 – Privacy and Security Management:
 *   - which apps are monitored (per channel) and alert sensitivity
 *   - permissions shortcuts
 *   - sync on/off, share redacted snippets
 *   - account (sign in / out, delete account + server data)
 *   - server address (connect the app to your backend)
 * ----------------------------------------------------------------------------
 */
import React, { useEffect, useState } from 'react';
import { Alert, Modal, View } from 'react-native';
import { SafeAreaView } from 'react-native-safe-area-context';
import { Body, Button, Card, ErrorState, Field, Muted, Screen, Segmented, Title, ToggleRow } from '../components/ui';
import { useApp } from '../context/AppContext';
import { MONITORED_APPS, API_BASE_URL, APP_VERSION } from '../config';
import { api, getBaseUrl } from '../api/client';
import { setApiBaseOverride } from '../storage/storage';
import * as native from '../native/guardian';
import WelcomeScreen from './WelcomeScreen';
import { spacing, useTheme } from '../theme';

/** ServerCard – change and test the backend address. */
function ServerCard() {
  const [url, setUrl] = useState('');
  const [status, setStatus] = useState(null); // {ok, text}
  const [loading, setLoading] = useState(false);
  useEffect(() => {
    getBaseUrl().then(setUrl);
  }, []);

  /** test() – saves the address and calls GET /api/health. */
  const test = async () => {
    const clean = url.trim().replace(/\/+$/, '');
    if (!/^https?:\/\/[^\s]+$/.test(clean)) return setStatus({ ok: false, text: 'Enter a full address starting with http:// or https://' });
    setLoading(true);
    setStatus(null);
    await setApiBaseOverride(clean === API_BASE_URL ? null : clean);
    try {
      const h = await api.health();
      setStatus({ ok: true, text: `Connected ✓ (engine ${h.engineVersion})` });
    } catch (e) {
      setStatus({ ok: false, text: e.message });
    } finally {
      setLoading(false);
    }
  };
  const reset = async () => {
    await setApiBaseOverride(null);
    setUrl(API_BASE_URL);
    setStatus(null);
  };

  return (
    <Card>
      <Body style={{ fontWeight: '800' }}>Server</Body>
      <Muted>Address of your Guardian backend. The app calls relative paths like /api/threats/sync on this address.</Muted>
      <Field value={url} onChangeText={setUrl} autoCapitalize="none" keyboardType="url" style={{ marginTop: spacing.sm }} />
      {status ? (status.ok ? <Muted style={{ color: '#0aac23' }}>{status.text}</Muted> : <ErrorState message={status.text} />) : null}
      <View style={{ flexDirection: 'row', gap: 8, marginTop: spacing.sm }}>
        <Button title="Save & test" onPress={test} loading={loading} style={{ flex: 1 }} />
        <Button title="Reset" variant="secondary" onPress={reset} />
      </View>
    </Card>
  );
}

export default function SettingsScreen() {
  const t = useTheme();
  const { settings, updateSettings, permissions, refreshPermissions, auth, signOut, deleteAccount, runSync } = useApp();
  const [showLogin, setShowLogin] = useState(false);
  const [busy, setBusy] = useState(null);

  /** setPrivacy(changes) – save locally and mirror to the server account. */
  const setPrivacy = async (changes) => {
    const next = await updateSettings(changes);
    if (auth) api.updateMe({ settings: { syncEnabled: next.syncEnabled, shareSnippets: next.shareSnippets } }).catch(() => {});
    if (changes.syncEnabled) runSync();
  };

  const confirmDeleteAccount = () =>
    Alert.alert('Delete account?', 'Your account and ALL data on the server will be permanently deleted. Local history stays on this phone.', [
      { text: 'Cancel', style: 'cancel' },
      {
        text: 'Delete',
        style: 'destructive',
        onPress: async () => {
          setBusy('delete');
          try {
            await deleteAccount();
          } catch (e) {
            Alert.alert('Could not delete account', e.message);
          } finally {
            setBusy(null);
          }
        },
      },
    ]);

  return (
    <Screen>
      <Title>Settings</Title>

      <Card>
        <Body style={{ fontWeight: '800' }}>Apps to monitor</Body>
        <Muted>Only notifications from the groups you enable are analysed. Everything else is ignored immediately.</Muted>
        {Object.entries(MONITORED_APPS).map(([key, info]) => (
          <ToggleRow
            key={key}
            title={info.label}
            description={Object.values(info.packages).filter((v, i, a) => a.indexOf(v) === i).join(', ')}
            value={!!settings.channels[key]}
            onValueChange={(v) => updateSettings({ channels: { [key]: v } })}
          />
        ))}
      </Card>

      <Card>
        <Body style={{ fontWeight: '800', marginBottom: spacing.sm }}>Alert sensitivity</Body>
        <Segmented
          value={settings.sensitivity}
          onChange={(v) => updateSettings({ sensitivity: v })}
          options={[{ value: 'low', label: 'Fewer' }, { value: 'balanced', label: 'Balanced' }, { value: 'high', label: 'More' }]}
        />
        <Muted style={{ marginTop: spacing.sm }}>
          {settings.sensitivity === 'high' ? 'Warns earlier – catches more scams but may show more false alarms.' : settings.sensitivity === 'low' ? 'Warns only for clearer threats – fewer interruptions.' : 'Uses the threshold optimised on validation data (recommended).'}
        </Muted>
      </Card>

      <Card>
        <Body style={{ fontWeight: '800' }}>Permissions</Body>
        <ToggleRow title="Notification access" description="Needed to read new notifications" value={permissions.notificationAccess} onValueChange={() => native.openNotificationAccessSettings()} />
        <ToggleRow title="Show alerts" description="Needed to display security warnings" value={permissions.postNotifications} onValueChange={() => native.requestPostNotificationPermission().then(refreshPermissions)} />
        <Button title="Battery & app permissions" variant="secondary" onPress={native.openAppSettings} style={{ marginTop: spacing.sm }} />
      </Card>

      <Card>
        <Body style={{ fontWeight: '800' }}>Privacy</Body>
        <Muted>Messages are analysed on this phone. Full message text is never uploaded.</Muted>
        <ToggleRow title="Sync detections to dashboard" description="Uploads risk, category, reasons and link domains (needs an account)." value={settings.syncEnabled} onValueChange={(v) => setPrivacy({ syncEnabled: v })} />
        <ToggleRow title="Include redacted snippet" description="Adds a short excerpt with codes, numbers, e-mails and amounts masked." value={settings.shareSnippets} onValueChange={(v) => setPrivacy({ shareSnippets: v })} disabled={!settings.syncEnabled} />
      </Card>

      <Card>
        <Body style={{ fontWeight: '800' }}>Account</Body>
        {auth ? (
          <>
            <Muted>{auth.user.name} · {auth.user.email}</Muted>
            <Button title="Sign out" variant="secondary" onPress={signOut} style={{ marginTop: spacing.sm }} />
            <Button title="Delete account and server data" variant="danger" onPress={confirmDeleteAccount} loading={busy === 'delete'} style={{ marginTop: spacing.sm }} />
          </>
        ) : (
          <>
            <Muted>Sign in to see your threat history and statistics on the web dashboard.</Muted>
            <Button title="Sign in / create account" onPress={() => setShowLogin(true)} style={{ marginTop: spacing.sm }} />
          </>
        )}
      </Card>

      <ServerCard />
      <Muted style={{ textAlign: 'center' }}>AI Digital Safety Guardian v{APP_VERSION}</Muted>

      <Modal visible={showLogin} animationType="slide" onRequestClose={() => setShowLogin(false)}>
        <SafeAreaView style={{ flex: 1, backgroundColor: t.bg }}>
          <Button title="Close" variant="secondary" onPress={() => setShowLogin(false)} style={{ margin: spacing.lg, alignSelf: 'flex-end' }} />
          <WelcomeScreen showSkip={false} onDone={() => setShowLogin(false)} />
        </SafeAreaView>
      </Modal>
    </Screen>
  );
}
