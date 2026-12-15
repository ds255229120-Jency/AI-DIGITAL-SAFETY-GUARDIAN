/**
 * mobile/src/theme.js
 * ----------------------------------------------------------------------------
 * Colours, spacing and shared styles (React Native StyleSheet = the app's CSS).
 * Supports light and dark mode.
 * ----------------------------------------------------------------------------
 */
import { useColorScheme } from 'react-native';

const light = {
  bg: '#f6f7f9',
  card: '#ffffff',
  border: '#e3e5e8',
  text: '#191919',
  text2: '#666666',
  primary: '#1b64be',
  primaryText: '#ffffff',
  danger: '#dc3c3d',
  input: '#ffffff',
};
const dark = {
  bg: '#0b0b0b',
  card: '#191919',
  border: '#2c2c2c',
  text: '#efefef',
  text2: '#9c9c9c',
  primary: '#338ced',
  primaryText: '#ffffff',
  danger: '#eb6263',
  input: '#111111',
};

/** Risk-level colours + icons (icon + label are always shown, never colour alone). */
export const LEVELS = {
  CRITICAL: { color: '#dc3c3d', text: '#ffffff', icon: '⛔', label: 'Critical' },
  HIGH: { color: '#f18a59', text: '#0b0b0b', icon: '▲', label: 'High' },
  MEDIUM: { color: '#fbb315', text: '#0b0b0b', icon: '●', label: 'Medium' },
  LOW: { color: '#84b9f3', text: '#0b0b0b', icon: '○', label: 'Low' },
  SAFE: { color: '#0aac23', text: '#ffffff', icon: '✓', label: 'Safe' },
};

/** useTheme() – returns the colour set for the current system theme. */
export function useTheme() {
  return useColorScheme() === 'dark' ? dark : light;
}

export const spacing = { xs: 4, sm: 8, md: 12, lg: 16, xl: 24 };
export const radius = 12;
