/**
 * mobile/src/screens/HistoryScreen.js
 * ----------------------------------------------------------------------------
 * Local detection history with filters, details (full explanation), user
 * feedback ("correct" / "false alarm") and deletion. Feedback helps measure
 * the false-positive rate (research evaluation).
 * ----------------------------------------------------------------------------
 */
import React, { useMemo, useState } from 'react';
import { Alert, FlatList, Modal, Pressable, RefreshControl, ScrollView, StyleSheet, View } from 'react-native';
import { SafeAreaView } from 'react-native-safe-area-context';
import { Badge, Body, Button, Card, EmptyState, Muted, Segmented, Title } from '../components/ui';
import ResultView from '../components/ResultView';
import { useApp } from '../context/AppContext';
import { spacing, useTheme } from '../theme';

const FILTERS = [
  { value: 'all', label: 'All' },
  { value: 'high', label: 'High risk' },
  { value: 'unsynced', label: 'Not synced' },
];

/** DetailModal – full explanation and actions for one detection. */
function DetailModal({ item, onClose }) {
  const t = useTheme();
  const { deleteHistoryItem, setFeedback } = useApp();
  if (!item) return null;

  const remove = () =>
    Alert.alert('Delete this record?', 'It will be removed from this phone.', [
      { text: 'Cancel', style: 'cancel' },
      { text: 'Delete', style: 'destructive', onPress: async () => { await deleteHistoryItem(item.id); onClose(); } },
    ]);

  return (
    <Modal visible animationType="slide" onRequestClose={onClose}>
      <SafeAreaView style={{ flex: 1, backgroundColor: t.bg }}>
        <ScrollView contentContainerStyle={{ padding: spacing.lg }}>
          <View style={styles.rowBetween}>
            <Title>Detection details</Title>
            <Button title="Close" variant="secondary" onPress={onClose} />
          </View>
          <Muted>
            {item.sourceApp || item.channel}{item.sender ? ` · ${item.sender}` : ''} · {new Date(item.detectedAt).toLocaleString()}
          </Muted>
          {item.snippet ? (
            <Card style={{ marginTop: spacing.md }}>
              <Muted>Message (sensitive parts hidden)</Muted>
              <Body>“{item.snippet}”</Body>
            </Card>
          ) : null}
          <Card style={{ marginTop: spacing.md }}>
            <ResultView result={item} />
          </Card>
          <Card>
            <Body style={{ fontWeight: '700' }}>Was this warning correct?</Body>
            <Muted>Your answer: {item.feedback ? item.feedback.replace('_', ' ') : 'not given'}</Muted>
            <View style={styles.actions}>
              <Button title="👍 Yes, a threat" variant="secondary" onPress={() => setFeedback(item.id, 'confirmed').then(onClose)} />
              <Button title="👎 False alarm" variant="secondary" onPress={() => setFeedback(item.id, 'false_positive').then(onClose)} />
            </View>
          </Card>
          <Muted>{item.synced ? '☁️ Synced to your dashboard' : '📱 Stored only on this phone'}</Muted>
          <Button title="Delete record" variant="danger" onPress={remove} style={{ marginTop: spacing.md }} />
        </ScrollView>
      </SafeAreaView>
    </Modal>
  );
}

export default function HistoryScreen() {
  const t = useTheme();
  const { history, reloadHistory, clearHistory } = useApp();
  const [filter, setFilter] = useState('all');
  const [selected, setSelected] = useState(null);
  const [refreshing, setRefreshing] = useState(false);

  const items = useMemo(() => {
    if (filter === 'high') return history.filter((h) => h.level === 'HIGH' || h.level === 'CRITICAL');
    if (filter === 'unsynced') return history.filter((h) => !h.synced);
    return history;
  }, [history, filter]);

  const confirmClear = () =>
    Alert.alert('Delete all local history?', 'This removes every record from this phone. Data already synced stays on the dashboard until you delete it there.', [
      { text: 'Cancel', style: 'cancel' },
      { text: 'Delete all', style: 'destructive', onPress: clearHistory },
    ]);

  return (
    <SafeAreaView style={{ flex: 1, backgroundColor: t.bg }} edges={['top', 'left', 'right']}>
      <FlatList
        data={items}
        keyExtractor={(i) => i.id}
        contentContainerStyle={styles.list}
        refreshControl={<RefreshControl refreshing={refreshing} onRefresh={async () => { setRefreshing(true); await reloadHistory(); setRefreshing(false); }} />}
        ListHeaderComponent={
          <View style={{ marginBottom: spacing.md }}>
            <Title>History</Title>
            <Segmented options={FILTERS} value={filter} onChange={setFilter} />
          </View>
        }
        ListEmptyComponent={<EmptyState icon="🗂️" title="Nothing here" text={filter === 'all' ? 'Detected threats will be listed here.' : 'No records match this filter.'} />}
        renderItem={({ item }) => (
          <Pressable onPress={() => setSelected(item)} accessibilityRole="button" accessibilityLabel={`${item.level} risk ${item.category}, open details`}>
            <Card>
              <View style={styles.rowBetween}>
                <Badge level={item.level} />
                <Muted>{item.riskScore}/100 {item.synced ? '☁️' : ''}</Muted>
              </View>
              <Body style={{ fontWeight: '700', marginTop: 6 }}>{item.category.charAt(0).toUpperCase() + item.category.slice(1)} · {item.sourceApp || item.channel}</Body>
              <Body numberOfLines={2}>{item.reasons[0]}</Body>
              <Muted>{new Date(item.detectedAt).toLocaleString()}</Muted>
            </Card>
          </Pressable>
        )}
        ListFooterComponent={history.length ? <Button title="Delete all local history" variant="danger" onPress={confirmClear} /> : null}
      />
      <DetailModal item={selected} onClose={() => setSelected(null)} />
    </SafeAreaView>
  );
}

const styles = StyleSheet.create({
  list: { padding: spacing.lg, paddingBottom: 40, maxWidth: 760, width: '100%', alignSelf: 'center' },
  rowBetween: { flexDirection: 'row', justifyContent: 'space-between', alignItems: 'center', gap: 8 },
  actions: { flexDirection: 'row', flexWrap: 'wrap', gap: 8, marginTop: spacing.sm },
});
