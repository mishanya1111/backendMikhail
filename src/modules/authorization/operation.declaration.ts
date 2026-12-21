import { SetMetadata } from '@nestjs/common';

export const AUTHZ_METADATA = 'authz:operation';

const NAME_PATTERN = /^[a-z][a-z0-9_]*$/;
const RECEIPT_PATTERN = /^[a-z0-9-]+$/;

export interface OperationDeclaration {
  public?: boolean;
  permission?: string;
  action?: string;
  receipt?: string;
}

function mergeDeclaration(
  patch: OperationDeclaration,
): MethodDecorator & ClassDecorator {
  return (
    target: object,
    propertyKey?: string | symbol,
    descriptor?: PropertyDescriptor,
  ) => {
    const storedOn = (descriptor?.value ?? target) as object;
    const raw: unknown = Reflect.getMetadata(AUTHZ_METADATA, storedOn);
    const existing =
      raw !== null && typeof raw === 'object'
        ? (raw as OperationDeclaration)
        : {};
    SetMetadata(AUTHZ_METADATA, { ...existing, ...patch })(
      target,
      propertyKey as string,
      descriptor as PropertyDescriptor,
    );
  };
}

export const Public = (): MethodDecorator & ClassDecorator =>
  mergeDeclaration({ public: true });

export const RequirePermission = (
  permission: string,
  action: string,
): MethodDecorator & ClassDecorator => mergeDeclaration({ permission, action });

export const Receipt = (header: string): MethodDecorator & ClassDecorator =>
  mergeDeclaration({ receipt: header.toLowerCase() });

export function declarationProblem(
  declaration: OperationDeclaration | undefined,
): string | null {
  if (!declaration) {
    return 'missing declaration';
  }

  if (
    (declaration.permission && !NAME_PATTERN.test(declaration.permission)) ||
    (declaration.action && !NAME_PATTERN.test(declaration.action))
  ) {
    return 'invalid permission or action name';
  }

  if (declaration.receipt && !RECEIPT_PATTERN.test(declaration.receipt)) {
    return 'invalid receipt header';
  }

  const hasPermission = Boolean(declaration.permission);
  const hasAction = Boolean(declaration.action);
  if (hasPermission !== hasAction) {
    return 'permission and action must be declared together';
  }

  const hasPair = hasPermission && hasAction;
  if (declaration.public && (hasPair || declaration.receipt)) {
    return 'public operation cannot declare a permission or a receipt';
  }

  if (!declaration.public && !hasPair && !declaration.receipt) {
    return 'missing declaration';
  }

  return null;
}
