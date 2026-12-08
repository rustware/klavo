import { LAUNCHED, robotsTxt } from '../site.config.mjs';

export function GET() {
  return new Response(robotsTxt(LAUNCHED), { headers: { 'Content-Type': 'text/plain; charset=utf-8' } });
}
