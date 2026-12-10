/** One sensor reading as the core words it, "name: 32.0 C", split into a name and a value in degrees. */
export function sensorOf(line: string): { name: string; value: string } | null {
  const m = /^(.*?):\s*(-?\d+(?:\.\d+)?)\s*(?:°\s*)?C$/.exec(line.trim());
  return m ? { name: m[1], value: `${m[2]} °C` } : null;
}
