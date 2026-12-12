<?php
//Adapted from: https://andyhinkle.com/blog/auto-ban-malicious-ips-on-cloudflare-with-laravel

namespace Mchev\Banhammer\Jobs;

use Illuminate\Contracts\Queue\ShouldQueue;
use Illuminate\Foundation\Queue\Queueable;
use Illuminate\Support\Facades\Config;
use Illuminate\Support\Facades\Http;
use Illuminate\Support\Facades\Log;

class UnBanIpOnCloudflare implements ShouldQueue
{
    use Queueable;

    public function __construct(public string $ip) {}

    public function handle(): void
    {
        $response = Http::withToken($this->token())
            ->get($this->rulesetUrl())
            ->throw();

        $rules = $response->json('result.rules', []);
        $targetRule = collect($rules)->firstWhere('id', $this->ruleId());

        if (! $targetRule) {
            return;
        }

        $current = $targetRule['expression'] ?? '';
        $parts = array_filter(
            explode(' or ', $current),
            fn (string $clause) => trim($clause) !== "(ip.src eq {$this->ip})"
        );

        // Cloudflare rejects empty rule expressions; keep a non-matching fallback if empty
        $updated = count($parts) > 0
            ? implode(' or ', $parts)
            : '(ip.src eq 0.0.0.0)';

        if ($updated === $current) {
            return;
        }

        Http::withToken($this->token())
            ->patch("{$this->rulesetUrl()}/rules/{$this->ruleId()}", [
                'action' => 'block',
                'description' => 'IP Ban',
                'enabled' => true,
                'expression' => $updated,
            ])
            ->throw();
    }

    private function rulesetUrl(): string
    {
        $zoneId = Config::string('ban.cloudflare.zone_id');
        $rulesetId = Config::string('ban.cloudflare.ruleset_id');

        return "https://api.cloudflare.com/client/v4/zones/{$zoneId}/rulesets/{$rulesetId}";
    }

    private function ruleId(): string
    {
        return Config::string('ban.cloudflare.rule_id');
    }

    private function token(): string
    {
        return Config::string('ban.cloudflare.token');
    }
}
