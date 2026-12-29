// SPDX-FileCopyrightText: 2026 mutedloop
// SPDX-License-Identifier: Apache-2.0

use wasm_bindgen::prelude::*;

#[wasm_bindgen]
pub fn generate() -> Result<Vec<u8>, JsError> {
    Ok(clathrate_rng::random_bytes::<32>()?.to_vec())
}
