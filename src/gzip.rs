// SPDX-License-Identifier: GPL-3.0-only
//! Gzip reader backed by flate2's maintained DEFLATE implementation.
//! MultiGzDecoder validates gzip checksums and reads concatenated members.
pub(crate) use flate2::read::MultiGzDecoder as GzDecoder;
