import { Injectable } from '@nestjs/common';
import { InjectRepository } from '@nestjs/typeorm';
import { Repository } from 'typeorm';

import { User, UserStatus } from './entities/user.entity';

@Injectable()
export class UsersService {
  constructor(
    @InjectRepository(User)
    private readonly usersRepository: Repository<User>,
  ) {}

  async findByEmail(email: string): Promise<User | null> {
    return this.usersRepository.findOne({ where: { email } });
  }

  async findById(id: string): Promise<User | null> {
    return this.usersRepository.findOne({ where: { id } });
  }

  async findAuthState(id: string): Promise<Pick<User, 'id' | 'status'> | null> {
    return this.usersRepository.findOne({
      where: { id },
      select: { id: true, status: true },
    });
  }

  findSafeProfile(
    id: string,
  ): Promise<Pick<
    User,
    | 'id'
    | 'email'
    | 'displayName'
    | 'photoKey'
    | 'status'
    | 'createdAt'
    | 'updatedAt'
  > | null> {
    return this.usersRepository.findOne({
      where: { id },
      select: {
        id: true,
        email: true,
        displayName: true,
        photoKey: true,
        status: true,
        createdAt: true,
        updatedAt: true,
      },
    });
  }

  findPhotoState(
    id: string,
  ): Promise<Pick<User, 'id' | 'status' | 'photoKey'> | null> {
    return this.usersRepository.findOne({
      where: { id },
      select: { id: true, status: true, photoKey: true },
    });
  }

  lockById(id: string): Promise<User | null> {
    return this.usersRepository.findOne({
      where: { id },
      lock: { mode: 'pessimistic_write' },
    });
  }

  async createUser(params: {
    email: string;
    passwordHash: string;
    status: UserStatus;
  }): Promise<User> {
    const user = this.usersRepository.create({
      email: params.email,
      passwordHash: params.passwordHash,
      status: params.status,
    });
    return this.usersRepository.save(user);
  }

  async activateUser(userId: string): Promise<User> {
    await this.usersRepository.update(
      { id: userId },
      { status: UserStatus.ACTIVE },
    );
    return this.usersRepository.findOneOrFail({ where: { id: userId } });
  }

  async deleteById(id: string): Promise<void> {
    await this.usersRepository.delete({ id });
  }
}
