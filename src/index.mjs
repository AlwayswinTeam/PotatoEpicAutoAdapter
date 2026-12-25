/*
 * PotatoEpicAutoAdapter — Public ESM entrypoint.
 * Copyright (C) 2026 AlwayswinTeam
 * Licensed under LGPL-3.0-or-later.
 */

export { extractBuildVersionFromHtml, hasAccountSigningWrapper, sliceSigningCode } from './slice.mjs';
export { executeSigningSlice, executeSigningSliceSync } from './sandbox.mjs';
export {
  adaptFromSources,
  adaptFromSourcesSync,
  adaptSnapshot,
  adaptSnapshotSync,
  adaptRemoteVersion,
  writeSigningArtifacts,
  sha256Hex,
  sha256Prefix8,
} from './adapter.mjs';
export { createSigningHelpers, signingCli, signingModule } from './runtime.mjs';
