/**
 * mobile/src/screens/WelcomeScreen.js
 * ----------------------------------------------------------------------------
 * Module 1 – registration & login. An account is OPTIONAL: protection runs
 * fully on the phone; an account is only needed to see history on the web
 * dashboard. Also reachable later from Settings > Account.
 * ----------------------------------------------------------------------------
 */
import React, { useState } from 'react';
import { KeyboardAvoidingView, Platform, StyleSheet, Text, View } from 'react-native';
import { Body, Button, Card, ErrorState, Field, Muted, Screen, Segmented, Title } from '../components/ui';
import { useApp } from '../context/AppContext';
import { spacing } from '../theme';

/**
 * validate(mode, form) – client-side checks so users get instant feedback.
 * @returns {object} field -> error message
 */
function validate(mode, { name, email, password }) {
  const e = {};
  if (mode === 'register' && name.trim().length < 2) e.name = 'Please enter your name.';
  if (!/^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/.test(email.trim())) e.email = 'Please enter a valid email address.';
  if (password.length < 8) e.password = 'Password must be at least 8 characters.';
  return e;
}

export default function WelcomeScreen({ onDone, showSkip = true }) {
  const { signIn, signUp, skipAccount } = useApp();
  const [mode, setMode] = useState('login');
  const [form, setForm] = useState({ name: '', email: '', password: '' });
  const [errors, setErrors] = useState({});
  const [error, setError] = useState(null);
  const [loading, setLoading] = useState(false);
  const set = (k) => (v) => setForm((f) => ({ ...f, [k]: v }));

  /** submit() – validate, call the API, show errors or finish. */
  const submit = async () => {
    const e = validate(mode, form);
    setErrors(e);
    if (Object.keys(e).length) return;
    setLoading(true);
    setError(null);
    try {
      if (mode === 'login') await signIn(form.email.trim(), form.password);
      else await signUp(form.name.trim(), form.email.trim(), form.password);
      onDone && onDone();
    } catch (err) {
      setError(err.message);
    } finally {
      setLoading(false);
    }
  };

  return (
    <KeyboardAvoidingView style={{ flex: 1 }} behavior={Platform.OS === 'ios' ? 'padding' : undefined}>
      <Screen>
        <View style={styles.hero}>
          <Text style={styles.logo}>🛡️</Text>
          <Title style={{ textAlign: 'center' }}>AI Digital Safety Guardian</Title>
          <Muted style={{ textAlign: 'center' }}>Real-time protection from scam messages, phishing links and fraudulent e-mails – analysed privately on your phone.</Muted>
        </View>
        <Card>
          <Segmented
            value={mode}
            onChange={(m) => { setMode(m); setErrors({}); setError(null); }}
            options={[{ value: 'login', label: 'Sign in' }, { value: 'register', label: 'Create account' }]}
          />
          <View style={{ height: spacing.lg }} />
          {mode === 'register' ? <Field label="Full name" value={form.name} onChangeText={set('name')} error={errors.name} autoComplete="name" /> : null}
          <Field label="Email" value={form.email} onChangeText={set('email')} error={errors.email} keyboardType="email-address" autoCapitalize="none" autoComplete="email" />
          <Field label="Password" value={form.password} onChangeText={set('password')} error={errors.password} secureTextEntry autoComplete={mode === 'login' ? 'password' : 'password-new'} />
          {error ? <ErrorState message={error} /> : null}
          <Button title={mode === 'login' ? 'Sign in' : 'Create account'} onPress={submit} loading={loading} />
        </Card>
        {showSkip ? (
          <Card>
            <Body style={{ fontWeight: '700' }}>No account? No problem.</Body>
            <Muted>All detection works offline on this phone. An account only adds the web dashboard with your threat history and statistics.</Muted>
            <Button title="Continue without an account" variant="secondary" onPress={skipAccount} style={{ marginTop: spacing.md }} />
          </Card>
        ) : null}
      </Screen>
    </KeyboardAvoidingView>
  );
}

const styles = StyleSheet.create({
  hero: { alignItems: 'center', marginVertical: spacing.xl },
  logo: { fontSize: 56, marginBottom: spacing.sm },
});
