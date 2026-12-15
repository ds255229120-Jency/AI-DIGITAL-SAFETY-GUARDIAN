/**
 * mobile/App.js
 * ----------------------------------------------------------------------------
 * Root component: providers + a minimal bottom tab bar (no navigation
 * library needed – keeps dependencies minimal).
 * Shows the Welcome (sign in / continue offline) screen on first launch.
 * ----------------------------------------------------------------------------
 */
import React, { useEffect, useState } from 'react';
import { Pressable, StatusBar, StyleSheet, Text, View, useColorScheme } from 'react-native';
import { SafeAreaProvider, useSafeAreaInsets } from 'react-native-safe-area-context';
import { AppProvider, useApp } from './src/context/AppContext';
import { LoadingState } from './src/components/ui';
import { getLaunchTab } from './src/native/guardian';
import WelcomeScreen from './src/screens/WelcomeScreen';
import HomeScreen from './src/screens/HomeScreen';
import ScanScreen from './src/screens/ScanScreen';
import HistoryScreen from './src/screens/HistoryScreen';
import SettingsScreen from './src/screens/SettingsScreen';
import { useTheme } from './src/theme';

const TABS = [
  { key: 'home', label: 'Home', icon: '🛡️' },
  { key: 'scan', label: 'Check', icon: '🔍' },
  { key: 'history', label: 'History', icon: '🗂️' },
  { key: 'settings', label: 'Settings', icon: '⚙️' },
];

/** TabBar – bottom navigation, respects the phone's gesture area. */
function TabBar({ current, onChange, badge }) {
  const t = useTheme();
  const insets = useSafeAreaInsets();
  return (
    <View style={[styles.tabbar, { backgroundColor: t.card, borderColor: t.border, paddingBottom: Math.max(insets.bottom, 6) }]} accessibilityRole="tablist">
      {TABS.map((tab) => {
        const active = tab.key === current;
        return (
          <Pressable key={tab.key} style={styles.tab} onPress={() => onChange(tab.key)} accessibilityRole="tab" accessibilityState={{ selected: active }} accessibilityLabel={tab.label}>
            <Text style={styles.icon}>{tab.icon}</Text>
            <Text style={[styles.tabLabel, { color: active ? t.primary : t.text2, fontWeight: active ? '800' : '500' }]}>
              {tab.label}
              {tab.key === 'history' && badge ? ` (${badge})` : ''}
            </Text>
          </Pressable>
        );
      })}
    </View>
  );
}

/** Main – chooses between loading, welcome and the tabbed app. */
function Main() {
  const t = useTheme();
  const { ready, onboarded, history } = useApp();
  const [tab, setTab] = useState('home');

  // Opened by tapping a security alert? Jump to History.
  useEffect(() => {
    getLaunchTab().then((name) => name && setTab(name)).catch(() => {});
  }, []);

  if (!ready) return <View style={{ flex: 1, backgroundColor: t.bg, justifyContent: 'center' }}><LoadingState text="Starting protection…" /></View>;
  if (!onboarded) return <WelcomeScreen />;

  const weekAgo = Date.now() - 7 * 86400000;
  const recent = history.filter((h) => Date.parse(h.detectedAt) > weekAgo).length;
  return (
    <View style={{ flex: 1, backgroundColor: t.bg }}>
      <View style={{ flex: 1 }}>
        {tab === 'home' && <HomeScreen onOpenHistory={() => setTab('history')} />}
        {tab === 'scan' && <ScanScreen />}
        {tab === 'history' && <HistoryScreen />}
        {tab === 'settings' && <SettingsScreen />}
      </View>
      <TabBar current={tab} onChange={setTab} badge={recent} />
    </View>
  );
}

export default function App() {
  const scheme = useColorScheme();
  return (
    <SafeAreaProvider>
      <StatusBar barStyle={scheme === 'dark' ? 'light-content' : 'dark-content'} />
      <AppProvider>
        <Main />
      </AppProvider>
    </SafeAreaProvider>
  );
}

const styles = StyleSheet.create({
  tabbar: { flexDirection: 'row', borderTopWidth: 1, paddingTop: 6 },
  tab: { flex: 1, alignItems: 'center', paddingVertical: 4 },
  icon: { fontSize: 20 },
  tabLabel: { fontSize: 12, marginTop: 2 },
});
