import { Transform } from 'class-transformer';
import {
  ArrayMaxSize,
  ArrayMinSize,
  IsArray,
  IsOptional,
  IsString,
  IsUUID,
  Matches,
  MaxLength,
  Validate,
  ValidatorConstraint,
  ValidatorConstraintInterface,
} from 'class-validator';

export const RBAC_NAME = /^[a-z][a-z0-9._-]{0,63}$/;

@ValidatorConstraint({ name: 'uniqueStrings', async: false })
export class UniqueStringsConstraint implements ValidatorConstraintInterface {
  validate(value: unknown): boolean {
    if (!Array.isArray(value)) {
      return false;
    }
    return new Set(value).size === value.length;
  }

  defaultMessage(): string {
    return 'Array values must be unique';
  }
}

function normalizeName({ value }: { value: unknown }): unknown {
  return typeof value === 'string' ? value.trim().toLowerCase() : value;
}

function normalizeOptionalText({ value }: { value: unknown }): unknown {
  if (typeof value !== 'string') {
    return value;
  }
  const trimmed = value.trim();
  return trimmed.length === 0 ? null : trimmed;
}

function normalizeNames({ value }: { value: unknown }): unknown {
  if (!Array.isArray(value)) {
    return value;
  }
  return value.map((item: unknown) =>
    typeof item === 'string' ? item.trim().toLowerCase() : item,
  );
}

export class RoleBodyDto {
  @Transform(normalizeName)
  @IsString()
  @Matches(RBAC_NAME)
  name: string;

  @Transform(normalizeOptionalText)
  @IsOptional()
  @IsString()
  @MaxLength(500)
  description?: string | null;
}

export class PermissionBodyDto {
  @Transform(normalizeName)
  @IsString()
  @Matches(RBAC_NAME)
  name: string;

  @Transform(normalizeOptionalText)
  @IsOptional()
  @IsString()
  @MaxLength(500)
  description?: string | null;

  @Transform(normalizeNames)
  @IsArray()
  @ArrayMinSize(1)
  @ArrayMaxSize(64)
  @IsString({ each: true })
  @Matches(RBAC_NAME, { each: true })
  @Validate(UniqueStringsConstraint)
  actions: string[];
}

export class GrantBodyDto {
  @IsUUID('4')
  roleId: string;

  @IsUUID('4')
  permissionId: string;

  @Transform(normalizeNames)
  @IsOptional()
  @IsArray()
  @ArrayMaxSize(64)
  @IsString({ each: true })
  @Matches(RBAC_NAME, { each: true })
  @Validate(UniqueStringsConstraint)
  actions?: string[];
}

export class UserRolesBodyDto {
  @IsArray()
  @ArrayMaxSize(64)
  @IsUUID('4', { each: true })
  @Validate(UniqueStringsConstraint)
  roleIds: string[];
}
