/**
 * Decimal amount helpers. The native coin has 18 decimals, like ETH.
 */

import { toBigInt, type Numberish } from './bytes.ts';

/** Decimals of the native coin. */
export const NATIVE_DECIMALS = 18;

/** `10^18`: one whole coin in wei. */
export const ONE_COIN = 10n ** 18n;

/** 1 gwei in wei. */
export const GWEI = 10n ** 9n;

/** Parse a decimal string such as `"1.5"` into the smallest unit. */
export function parseUnits(amount: string, decimals = NATIVE_DECIMALS): bigint {
  const s = amount.trim();
  const m = /^(\d*)(?:\.(\d*))?$/.exec(s);
  if (!m || s === '' || s === '.') throw new Error(`invalid amount: ${amount}`);
  const whole = m[1] ?? '';
  const frac = m[2] ?? '';
  if (frac.length > decimals) throw new Error(`too many decimals in ${amount} (max ${decimals})`);
  return BigInt(whole || '0') * 10n ** BigInt(decimals) + BigInt(frac.padEnd(decimals, '0') || '0');
}

/** Format an amount in the smallest unit as a decimal string (no trailing zeros). */
export function formatUnits(value: Numberish, decimals = NATIVE_DECIMALS): string {
  let v = toBigInt(value);
  const neg = v < 0n;
  if (neg) v = -v;
  const base = 10n ** BigInt(decimals);
  const whole = v / base;
  const frac = (v % base).toString().padStart(decimals, '0').replace(/0+$/, '');
  return `${neg ? '-' : ''}${whole}${frac ? `.${frac}` : ''}`;
}
