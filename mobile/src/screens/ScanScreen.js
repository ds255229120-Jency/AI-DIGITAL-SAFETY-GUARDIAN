/**
 * mobile/src/screens/ScanScreen.js
 * ----------------------------------------------------------------------------
 * Manual check of a message, e-mail or link (Modules 3, 4, 5).
 *   "Check on this phone"  – instant, private, offline (shared engine).
 *   "Deep check online"    – sends it to the backend, which also queries
 *                            threat-intelligence sources (Safe Browsing,
 *                            URLhaus, blocklist). Asks before uploading.
 * ----------------------------------------------------------------------------
 */
import React, { useState } from 'react';
import { Alert, View } from 'react-native';
import { Button, Card, EmptyState, ErrorState, Field, LoadingState, Muted, Screen, Segmented, Title } from '../components/ui';
import ResultView from '../components/ResultView';
import { api } from '../api/client';
import { addToHistory, analyzeContent, toHistoryItem } from '../services/analysis';
import { spacing } from '../theme';

const TYPES = [
  { value: 'sms', label: 'Message' },
  { value: 'email', label: 'E-mail' },
  { value: 'url', label: 'Link' },
];

export default function ScanScreen() {
  const [type, setType] = useState('sms');
  const [form, setForm] = useState({ text: '', sender: '', from: '', subject: '', url: '' });
  const [result, setResult] = useState(null);
  const [error, setError] = useState(null);
  const [loading, setLoading] = useState(false);
  const [saved, setSaved] = useState(false);
  const set = (k) => (v) => setForm((f) => ({ ...f, [k]: v }));

  /** buildInput() – engine/API input from the form, or null if empty. */
  const buildInput = () => {
    if (type === 'url') return form.url.trim() ? { channel: 'url', url: form.url.trim() } : null;
    if (type === 'email') return form.text.trim() || form.subject.trim() ? { channel: 'email', text: form.text.trim(), from: form.from.trim(), subject: form.subject.trim() } : null;
    return form.text.trim() ? { channel: 'sms', text: form.text.trim(), sender: form.sender.trim() } : null;
  };

  /** checkLocal() – private on-device analysis. */
  const checkLocal = () => {
    const input = buildInput();
    if (!input) return setError(type === 'url' ? 'Please enter a link to check.' : 'Please paste the text to check.');
    setError(null);
    setSaved(false);
    setResult(analyzeContent(input));
  };

  /** checkOnline() – server analysis with threat intelligence (after consent). */
  const checkOnline = () => {
    const input = buildInput();
    if (!input) return setError(type === 'url' ? 'Please enter a link to check.' : 'Please paste the text to check.');
    Alert.alert('Send for deep check?', 'The content will be sent to your Guardian server to check links against threat-intelligence lists. It is not stored unless you save it.', [
      { text: 'Cancel', style: 'cancel' },
      {
        text: 'Send',
        onPress: async () => {
          setLoading(true);
          setError(null);
          setSaved(false);
          try {
            const { result: r } = await api.analyze(input);
            setResult(r);
          } catch (e) {
            setError(e.message);
          } finally {
            setLoading(false);
          }
        },
      },
    ]);
  };

  /** save() – keep this result in local history (and sync if enabled). */
  const save = async () => {
    const input = buildInput();
    await addToHistory(toHistoryItem(result, { text: input.text || input.url || input.subject, sender: input.sender || input.from, appName: 'Manual check', source: 'manual' }));
    setSaved(true);
  };

  return (
    <Screen>
      <Title>Check something suspicious</Title>
      <Muted style={{ marginBottom: spacing.md }}>Paste a message, e-mail or link to see how risky it is and why.</Muted>
      <Card>
        <Segmented options={TYPES} value={type} onChange={(v) => { setType(v); setResult(null); setError(null); }} />
        <View style={{ height: spacing.md }} />
        {type === 'sms' ? (
          <>
            <Field label="Sender (optional)" value={form.sender} onChangeText={set('sender')} placeholder="+91 98765 43210 or VM-HDFCBK" />
            <Field label="Message" value={form.text} onChangeText={set('text')} multiline placeholder="Paste the message here…" maxLength={20000} />
          </>
        ) : null}
        {type === 'email' ? (
          <>
            <Field label="From" value={form.from} onChangeText={set('from')} autoCapitalize="none" placeholder='"Bank" <alerts@bank-secure.xyz>' />
            <Field label="Subject" value={form.subject} onChangeText={set('subject')} />
            <Field label="E-mail text" value={form.text} onChangeText={set('text')} multiline maxLength={20000} />
          </>
        ) : null}
        {type === 'url' ? <Field label="Link" value={form.url} onChangeText={set('url')} autoCapitalize="none" keyboardType="url" placeholder="http://example-login.xyz" /> : null}
        {error ? <ErrorState message={error} /> : null}
        <Button title="Check on this phone" onPress={checkLocal} disabled={loading} />
        <Button title="Deep check online (threat intelligence)" variant="secondary" onPress={checkOnline} loading={loading} style={{ marginTop: spacing.sm }} />
      </Card>

      <Card>
        {loading ? (
          <LoadingState text="Checking with threat-intelligence sources…" />
        ) : result ? (
          <>
            <ResultView result={result} />
            {result.level !== 'SAFE' ? (
              <Button title={saved ? '✓ Saved to history' : 'Save to history'} variant="secondary" disabled={saved} onPress={save} style={{ marginTop: spacing.md }} />
            ) : null}
          </>
        ) : (
          <EmptyState icon="🔍" title="No result yet" text="Your result with explanations will appear here." />
        )}
      </Card>
    </Screen>
  );
}
