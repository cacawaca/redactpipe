const WARNING = 'This file holds the original secrets and personal data. Do not commit, share or paste it. Delete it when you are done.';

export const serializeMap = (map) => `${JSON.stringify({ warning: WARNING, format: 'redactpipe-map', version: 1, ...map }, null, 2)}\n`;

/** @throws {Error} when the text is not a map written by redactpipe */
export function parseMap(json) {
  let data;
  try { data = JSON.parse(json.replace(/^\ufeff/, '')); } catch { /* reported below */ }
  const valid = data?.format === 'redactpipe-map' && data.version === 1 && data.values && typeof data.values === 'object'
    && Object.values(data.values).every((v) => typeof v === 'string') && Array.isArray(data.reserved);
  if (!valid) throw new Error('not a redactpipe map file');
  return { values: data.values, reserved: data.reserved };
}
