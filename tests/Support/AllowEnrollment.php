<?php

declare(strict_types=1);

namespace Gemvc\Mesh\Auth\Gemvc\Tests\Support;

use Gemvc\Mesh\Contracts\Identity\EnrollmentRequest;
use Gemvc\Mesh\Contracts\Identity\MembershipCredential;
use Gemvc\Mesh\Contracts\Node\NodeCapability;
use Gemvc\Mesh\Identity\Enrollment\EnrollmentAuthorizer;

final class AllowEnrollment implements EnrollmentAuthorizer
{
    public function grant(EnrollmentRequest $request): array
    {
        return [NodeCapability::Business];
    }

    public function permitRenewal(MembershipCredential $current): void
    {
    }
}
