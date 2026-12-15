/**
 * mobile/src/components/ResultView.js
 * ----------------------------------------------------------------------------
 * Explainable result (Module 6/7): risk score, level, category, the reasons
 * behind the decision, recommended actions, links found and the share each
 * detector contributed. Used by the Scan screen and the History details.
 * ----------------------------------------------------------------------------
 */
import React from 'react';
import { StyleSheet, Text, View } from 'react-native';
import { Badge, Body, Muted } from './ui';
import { LEVELS, spacing, useTheme } from '../theme';

const cap = (s) => String(s || '').charAt(0).toUpperCase() + String(s || '').slice(1);

/**
 * ScoreBar – horizontal 0..100 meter coloured by level.
 */
function ScoreBar({ score, level }) {
  const t = useTheme();
  return (
    <View style={[styles.track, { backgroundColor: t.border }]} accessibilityLabel={`Risk score ${score} out of 100`}>
      <View style={[styles.fill, { width: `${Math.max(2, score)}%`, backgroundColor: (LEVELS[level] || LEVELS.LOW).color }]} />
    </View>
  );
}

/**
 * ResultView
 * @param {object} props.result – engine result OR history item (both have
 *        riskScore, level, category, reasons, recommendations, urls)
 */
export default function ResultView({ result }) {
  const t = useTheme();
  const c = result.components;
  return (
    <View>
      <View style={styles.head}>
        <Text style={[styles.score, { color: t.text }]}>{result.riskScore}</Text>
        <View style={{ flex: 1 }}>
          <Badge level={result.level} />
          <Body style={{ fontWeight: '700', marginTop: 4 }}>{result.level === 'SAFE' ? 'Looks safe' : `Possible ${cap(result.category)}`}</Body>
          <Muted>Risk score out of 100{result.latencyMs !== undefined ? ` · analysed on-device in ${result.latencyMs} ms` : ''}</Muted>
        </View>
      </View>
      <ScoreBar score={result.riskScore} level={result.level} />

      <Text style={[styles.h, { color: t.text }]}>Why</Text>
      {result.reasons.map((r, i) => (
        <Body key={i} style={styles.li}>• {r}</Body>
      ))}

      {result.recommendations && result.recommendations.length ? (
        <>
          <Text style={[styles.h, { color: t.text }]}>What to do</Text>
          {result.recommendations.map((r, i) => (
            <Body key={i} style={styles.li}>✓ {r}</Body>
          ))}
        </>
      ) : null}

      {result.urls && result.urls.length ? (
        <>
          <Text style={[styles.h, { color: t.text }]}>Links found</Text>
          {result.urls.map((u, i) => (
            <View key={i} style={[styles.urlRow, { borderColor: t.border }]}>
              <Body style={{ flex: 1 }} numberOfLines={1}>{u.domain}</Body>
              <Muted>{cap(u.label)} · {Math.round(u.score * 100)}%</Muted>
            </View>
          ))}
        </>
      ) : null}

      {c ? (
        <>
          <Text style={[styles.h, { color: t.text }]}>Detector signals</Text>
          <View style={styles.grid}>
            {[['NLP patterns', c.linguistic], ['ML classifier', c.classifier], ['URL model', c.url], ['Email checks', c.email], ['Sender context', c.context]].map(([k, v]) => (
              <View key={k} style={[styles.cell, { backgroundColor: t.bg }]}>
                <Muted>{k}</Muted>
                <Body style={{ fontWeight: '700' }}>{Math.round(v * 100)}%</Body>
              </View>
            ))}
          </View>
        </>
      ) : null}
    </View>
  );
}

const styles = StyleSheet.create({
  head: { flexDirection: 'row', alignItems: 'center', gap: spacing.md, marginBottom: spacing.sm },
  score: { fontSize: 40, fontWeight: '800', minWidth: 64, textAlign: 'center' },
  track: { height: 8, borderRadius: 4, overflow: 'hidden', marginBottom: spacing.sm },
  fill: { height: 8, borderRadius: 4 },
  h: { fontSize: 16, fontWeight: '700', marginTop: spacing.md, marginBottom: spacing.xs },
  li: { marginBottom: 4 },
  urlRow: { flexDirection: 'row', alignItems: 'center', borderBottomWidth: 1, paddingVertical: 6, gap: 8 },
  grid: { flexDirection: 'row', flexWrap: 'wrap', gap: 8 },
  cell: { borderRadius: 8, padding: 8, minWidth: 100, flexGrow: 1 },
});
