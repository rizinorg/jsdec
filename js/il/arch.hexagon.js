// SPDX-FileCopyrightText: 2026 Giovanni Dante Grazioli <deroad@kumo.xn--q9jyb4c>
// SPDX-License-Identifier: LGPL-3.0-only

/*
 * Hexagon rules (see arch.js).
 *
 * The instructions of a packet are executed together: the rizin lifter gives the
 * RzIL of the whole packet to its first instruction, and it ends with the jump
 * (if any); the other instructions are empty.
 */

export default function hexagon() {
	return { packets: true };
}
