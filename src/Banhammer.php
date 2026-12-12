<?php

namespace Mchev\Banhammer;

use Illuminate\Support\Facades\Cache;
use Mchev\Banhammer\Jobs\UnBanIpOnCloudflare;

class Banhammer
{
    public static function unbanExpired(): void
    {
        config('ban.model')::expired()->delete();
        Cache::forget('banned-ips');
        Cache::forget('banned-ips-with-expiration');

        //If Cloudflare enabled, dispatch job to unban in cloudflare
        if(config('ban.cloudflare.enabled') === true){
            foreach($ips as $bannedIpInfo){
                UnBanIpOnCloudflare::dispatch($bannedIpInfo->ip);
            }
        }
    }

    public static function cleanExpiredCache(): void
    {
        Cache::forget('banned-ips');
        Cache::forget('banned-ips-with-expiration');
    }

    public static function clear(): void
    {
        config('ban.model')::onlyTrashed()->forceDelete();
    }
}
