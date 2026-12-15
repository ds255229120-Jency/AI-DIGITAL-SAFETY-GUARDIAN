/**
 * mobile/src/components/ui.js
 * ----------------------------------------------------------------------------
 * Reusable UI building blocks (StyleSheet based, light/dark aware):
 *   Screen, Card, Title, Body, Button, Field, ToggleRow, Badge,
 *   LoadingState, ErrorState, EmptyState, Segmented
 * ----------------------------------------------------------------------------
 */
import React from 'react';
import { ActivityIndicator, Pressable, ScrollView, StyleSheet, Switch, Text, TextInput, View, useWindowDimensions } from 'react-native';
import { SafeAreaView } from 'react-native-safe-area-context';
import { LEVELS, radius, spacing, useTheme } from '../theme';

/**
 * Screen – safe-area aware, scrollable page. On tablets / landscape the
 * content is centred with a max width so lines stay readable (responsive).
 */
export function Screen({ children, scroll = true, refreshControl }) {
  const t = useTheme();
  const { width } = useWindowDimensions();
  const inner = <View style={[styles.inner, { maxWidth: width > 760 ? 720 : undefined }]}>{children}</View>;
  return (
    <SafeAreaView style={[styles.screen, { backgroundColor: t.bg }]} edges={['top', 'left', 'right']}>
      {scroll ? (
        <ScrollView contentContainerStyle={styles.scroll} keyboardShouldPersistTaps="handled" refreshControl={refreshControl}>
          {inner}
        </ScrollView>
      ) : (
        inner
      )}
    </SafeAreaView>
  );
}

/** Card – rounded surface with border. */
export function Card({ children, style }) {
  const t = useTheme();
  return <View style={[styles.card, { backgroundColor: t.card, borderColor: t.border }, style]}>{children}</View>;
}

/** Title / Body / Muted – text styles. */
export function Title({ children, style }) {
  const t = useTheme();
  return <Text style={[styles.title, { color: t.text }, style]} accessibilityRole="header">{children}</Text>;
}
export function Body({ children, style, ...rest }) {
  const t = useTheme();
  return <Text style={[styles.body, { color: t.text }, style]} {...rest}>{children}</Text>;
}
export function Muted({ children, style }) {
  const t = useTheme();
  return <Text style={[styles.muted, { color: t.text2 }, style]}>{children}</Text>;
}

/**
 * Button – variants: primary | secondary | danger. Shows a spinner and is
 * disabled while `loading` is true (loading state).
 */
export function Button({ title, onPress, variant = 'primary', loading = false, disabled = false, style, accessibilityLabel }) {
  const t = useTheme();
  const bg = variant === 'primary' ? t.primary : 'transparent';
  const fg = variant === 'primary' ? t.primaryText : variant === 'danger' ? t.danger : t.text;
  const border = variant === 'primary' ? t.primary : variant === 'danger' ? t.danger : t.border;
  return (
    <Pressable
      onPress={onPress}
      disabled={disabled || loading}
      accessibilityRole="button"
      accessibilityLabel={accessibilityLabel || title}
      accessibilityState={{ disabled: disabled || loading, busy: loading }}
      style={({ pressed }) => [styles.button, { backgroundColor: bg, borderColor: border, opacity: disabled ? 0.5 : pressed ? 0.8 : 1 }, style]}>
      {loading ? <ActivityIndicator color={fg} size="small" style={{ marginRight: 8 }} /> : null}
      <Text style={[styles.buttonText, { color: fg }]}>{title}</Text>
    </Pressable>
  );
}

/** Field – labelled text input with optional error message. */
export function Field({ label, error, multiline, style, ...props }) {
  const t = useTheme();
  return (
    <View style={{ marginBottom: spacing.md }}>
      {label ? <Text style={[styles.label, { color: t.text }]}>{label}</Text> : null}
      <TextInput
        placeholderTextColor={t.text2}
        multiline={multiline}
        style={[styles.input, { color: t.text, backgroundColor: t.input, borderColor: error ? t.danger : t.border }, multiline && styles.multiline, style]}
        accessibilityLabel={label}
        {...props}
      />
      {error ? <Text style={[styles.error, { color: t.danger }]}>{error}</Text> : null}
    </View>
  );
}

/** ToggleRow – a setting with title, description and switch. */
export function ToggleRow({ title, description, value, onValueChange, disabled }) {
  const t = useTheme();
  return (
    <View style={styles.toggleRow}>
      <View style={{ flex: 1, paddingRight: spacing.md }}>
        <Text style={[styles.body, { color: t.text, fontWeight: '600' }]}>{title}</Text>
        {description ? <Text style={[styles.muted, { color: t.text2 }]}>{description}</Text> : null}
      </View>
      <Switch value={value} onValueChange={onValueChange} disabled={disabled} accessibilityLabel={title} trackColor={{ true: t.primary }} />
    </View>
  );
}

/** Segmented – small choice control (e.g. sensitivity Low / Balanced / High). */
export function Segmented({ options, value, onChange }) {
  const t = useTheme();
  return (
    <View style={[styles.segmented, { borderColor: t.border }]} accessibilityRole="radiogroup">
      {options.map((o) => {
        const active = o.value === value;
        return (
          <Pressable
            key={o.value}
            onPress={() => onChange(o.value)}
            accessibilityRole="radio"
            accessibilityState={{ selected: active }}
            style={[styles.segment, active && { backgroundColor: t.primary }]}>
            <Text style={{ color: active ? t.primaryText : t.text, fontWeight: '600' }}>{o.label}</Text>
          </Pressable>
        );
      })}
    </View>
  );
}

/** Badge – risk level with icon + text (colour is never the only cue). */
export function Badge({ level }) {
  const l = LEVELS[level] || LEVELS.LOW;
  return (
    <View style={[styles.badge, { backgroundColor: l.color }]} accessibilityLabel={`${l.label} risk`}>
      <Text style={[styles.badgeText, { color: l.text }]}>
        {l.icon} {l.label}
      </Text>
    </View>
  );
}

/** LoadingState / ErrorState / EmptyState – consistent feedback for async screens. */
export function LoadingState({ text = 'Loading…' }) {
  const t = useTheme();
  return (
    <View style={styles.state} accessibilityLiveRegion="polite">
      <ActivityIndicator size="large" color={t.primary} />
      <Text style={[styles.muted, { color: t.text2, marginTop: spacing.sm }]}>{text}</Text>
    </View>
  );
}
export function ErrorState({ message, onRetry }) {
  const t = useTheme();
  return (
    <View style={[styles.errorBox, { borderColor: t.danger }]} accessibilityRole="alert">
      <Text style={[styles.body, { color: t.danger }]}>⚠️ {message}</Text>
      {onRetry ? <Button title="Try again" variant="secondary" onPress={onRetry} style={{ marginTop: spacing.sm, alignSelf: 'flex-start' }} /> : null}
    </View>
  );
}
export function EmptyState({ icon = '📭', title, text }) {
  const t = useTheme();
  return (
    <View style={styles.state}>
      <Text style={{ fontSize: 36 }}>{icon}</Text>
      {title ? <Text style={[styles.body, { color: t.text, fontWeight: '700', marginTop: spacing.sm }]}>{title}</Text> : null}
      {text ? <Text style={[styles.muted, { color: t.text2, textAlign: 'center' }]}>{text}</Text> : null}
    </View>
  );
}

const styles = StyleSheet.create({
  screen: { flex: 1 },
  scroll: { padding: spacing.lg, paddingBottom: 40 },
  inner: { width: '100%', alignSelf: 'center' },
  card: { borderWidth: 1, borderRadius: radius, padding: spacing.lg, marginBottom: spacing.md },
  title: { fontSize: 20, fontWeight: '700', marginBottom: spacing.sm },
  body: { fontSize: 15, lineHeight: 21 },
  muted: { fontSize: 13, lineHeight: 18 },
  button: { flexDirection: 'row', alignItems: 'center', justifyContent: 'center', borderWidth: 1, borderRadius: 10, paddingVertical: 12, paddingHorizontal: 16, minHeight: 46 },
  buttonText: { fontSize: 15, fontWeight: '700' },
  label: { fontSize: 14, fontWeight: '600', marginBottom: 6 },
  input: { borderWidth: 1, borderRadius: 10, paddingHorizontal: 12, paddingVertical: 10, fontSize: 15, minHeight: 46 },
  multiline: { minHeight: 120, textAlignVertical: 'top' },
  error: { fontSize: 13, marginTop: 4 },
  toggleRow: { flexDirection: 'row', alignItems: 'center', paddingVertical: spacing.sm },
  segmented: { flexDirection: 'row', borderWidth: 1, borderRadius: 10, overflow: 'hidden' },
  segment: { flex: 1, paddingVertical: 10, alignItems: 'center' },
  badge: { borderRadius: 999, paddingHorizontal: 10, paddingVertical: 3, alignSelf: 'flex-start' },
  badgeText: { fontSize: 12, fontWeight: '700' },
  state: { alignItems: 'center', justifyContent: 'center', padding: 32 },
  errorBox: { borderWidth: 1, borderRadius: 10, padding: spacing.md, marginVertical: spacing.sm },
});
