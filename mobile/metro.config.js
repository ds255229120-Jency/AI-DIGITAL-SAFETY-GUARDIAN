/**
 * mobile/metro.config.js
 * ----------------------------------------------------------------------------
 * Metro bundler configuration.
 * The detection engine lives in ../engine (shared with the backend), so we
 * tell Metro to also watch that folder. This way the phone and the server
 * always run exactly the same detection code and trained model.
 * ----------------------------------------------------------------------------
 */
const path = require('path');
const { getDefaultConfig, mergeConfig } = require('@react-native/metro-config');

const engineDir = path.resolve(__dirname, '..', 'engine');

const config = {
  watchFolders: [engineDir],
  resolver: {
    // modules required from ../engine resolve from this app's node_modules
    nodeModulesPaths: [path.resolve(__dirname, 'node_modules')],
  },
};

module.exports = mergeConfig(getDefaultConfig(__dirname), config);
