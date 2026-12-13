<?php

declare(strict_types=1);

namespace Gemvc\Mesh\Auth\Gemvc;

use Gemvc\Mesh\Contracts\Exception\AuthenticationFailed;
use Gemvc\Mesh\Contracts\Exception\InvalidContractException;
use Gemvc\Mesh\Contracts\Support\Identifier;

/**
 * Explicit mapping from GEMVC organizational claims to a Mesh tenant.
 *
 * `company_id` and `branch_id` are GEMVC application claims. They are not Mesh tenants.
 * This mapping never infers a tenant from those claims unless the operator lists the
 * allowed integer claim values and the tenant each value may become.
 */
final readonly class GemvcTenantMapping
{
    public const SOURCE_NONE = 'none';

    public const SOURCE_COMPANY_ID = 'company_id';

    public const SOURCE_BRANCH_ID = 'branch_id';

    /**
     * @param array<int, string> $claimValueToTenant Positive GEMVC claim integer => Mesh tenant
     */
    private function __construct(
        public string $source,
        public array $claimValueToTenant,
    ) {
    }

    public static function none(): self
    {
        return new self(self::SOURCE_NONE, []);
    }

    /**
     * @param array<int, string> $companyIdToTenant
     */
    public static function fromCompanyId(array $companyIdToTenant): self
    {
        return new self(self::SOURCE_COMPANY_ID, self::normalizeIntegerMap($companyIdToTenant, 'company_id'));
    }

    /**
     * @param array<int, string> $branchIdToTenant
     */
    public static function fromBranchId(array $branchIdToTenant): self
    {
        return new self(self::SOURCE_BRANCH_ID, self::normalizeIntegerMap($branchIdToTenant, 'branch_id'));
    }

    public function tenant(?int $companyId, ?int $branchId): ?string
    {
        if ($this->source === self::SOURCE_NONE) {
            return null;
        }
        $claim = $this->source === self::SOURCE_COMPANY_ID ? $companyId : $branchId;
        $other = $this->source === self::SOURCE_COMPANY_ID ? $branchId : $companyId;
        if ($claim === null) {
            if ($other !== null) {
                throw new AuthenticationFailed('GEMVC tenant mapping is ambiguous: the configured organizational claim is missing.');
            }
            throw new AuthenticationFailed('GEMVC token is missing the claim required for tenant mapping.');
        }
        if (!isset($this->claimValueToTenant[$claim])) {
            throw new AuthenticationFailed('GEMVC organizational claim is not an authorized Mesh tenant.');
        }

        return $this->claimValueToTenant[$claim];
    }

    /**
     * @param array<int, string> $map
     * @return array<int, string>
     */
    private static function normalizeIntegerMap(array $map, string $claim): array
    {
        if ($map === []) {
            throw new InvalidContractException('Tenant mapping for ' . $claim . ' needs at least one authorized value.');
        }
        $out = [];
        foreach ($map as $id => $tenant) {
            if ($id < 1) {
                throw new InvalidContractException('Mapped ' . $claim . ' must be a positive integer.');
            }
            $normalized = Identifier::assert($tenant, 'Tenant');
            if (isset($out[$id])) {
                throw new InvalidContractException('Mapped ' . $claim . ' must not contain duplicates.');
            }
            $out[$id] = $normalized;
        }

        return $out;
    }
}
