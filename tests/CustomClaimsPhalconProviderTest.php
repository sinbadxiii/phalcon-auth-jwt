<?php

namespace Sinbadxiii\PhalconAuthJWT\Tests;

use Sinbadxiii\PhalconAuthJWT\Providers\JWT\Phalcon;
use Sinbadxiii\PhalconAuthJWT\Providers\JWT\ProviderInterface;

/**
 * Same scenarios as CustomClaimsTest, but signed by the native Phalcon provider.
 */
class CustomClaimsPhalconProviderTest extends CustomClaimsTest
{
    protected function makeProvider(): ProviderInterface
    {
        return new Phalcon(self::SECRET, 'HS256', []);
    }
}
