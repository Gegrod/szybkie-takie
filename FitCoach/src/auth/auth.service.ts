
import {
  Injectable,
  UnauthorizedException,
  ForbiddenException,
} from '@nestjs/common';

import { JwtService } from '@nestjs/jwt';
import { PrismaService } from '../prisma/prisma.service';
import * as argon2 from 'argon2';
import { randomBytes, createHash } from 'crypto';
import { authenticator } from 'otplib';

@Injectable()
export class AuthService {
  private readonly accessExpiresIn = '10m';
  private readonly refreshLifetime =
    30 * 24 * 60 * 60 * 1000;

  constructor(
    private readonly prisma: PrismaService,
    private readonly jwt: JwtService,
  ) {}

  private hashToken(token: string): string {
    return createHash('sha256')
      .update(token)
      .digest('hex');
  }

  // Step 1: Verify email and password
  async login(email: string, password: string) {
    const user = await this.prisma.user.findUnique({
      where: { email: email.toLowerCase() },
    });

    if (
      !user ||
      !user.passwordHash ||
      !user.isActive ||
      !(await argon2.verify(user.passwordHash, password))
    ) {
      throw new UnauthorizedException(
        'Invalid email or password',
      );
    }

    // MFA is mandatory for password-based login
    if (!user.mfaEnabled || !user.mfaSecret) {
      throw new ForbiddenException(
        'MFA setup is required',
      );
    }

    // Issue a short-lived MFA challenge, not an access token
    const challengeToken = await this.jwt.signAsync(
      {
        sub: user.id,
        purpose: 'mfa',
      },
      { expiresIn: '5m' },
    );

    return {
      mfaRequired: true,
      challengeToken,
    };
  }

  // Step 2: Verify MFA and issue session tokens
  async verifyMfa(
    challengeToken: string,
    code: string,
  ) {
    let payload: any;

    try {
      payload = await this.jwt.verifyAsync(challengeToken);
    } catch {
      throw new UnauthorizedException(
        'Invalid or expired MFA challenge',
      );
    }

    if (payload.purpose !== 'mfa' || !payload.sub) {
      throw new UnauthorizedException(
        'Invalid MFA challenge',
      );
    }

    const user = await this.prisma.user.findUnique({
      where: { id: payload.sub },
    });

    if (!user || !user.isActive || !user.mfaSecret) {
      throw new UnauthorizedException(
        'Authentication failed',
      );
    }

    const valid = authenticator.verify({
      token: code,
      secret: user.mfaSecret,
    });

    if (!valid) {
      throw new UnauthorizedException(
        'Invalid authentication code',
      );
    }

    return this.createSession(user.id);
  }

  // Step 3: Create access and refresh tokens
  private async createSession(userId: string) {
    const accessToken = await this.jwt.signAsync(
      {
        sub: userId,
        purpose: 'access',
      },
      { expiresIn: this.accessExpiresIn },
    );

    const refreshToken = randomBytes(48).toString('hex');

    await this.prisma.refreshSession.create({
      data: {
        userId,
        tokenHash: this.hashToken(refreshToken),
        expiresAt: new Date(
          Date.now() + this.refreshLifetime,
        ),
      },
    });

    return {
      accessToken,
      refreshToken,
      tokenType: 'Bearer',
      expiresIn: 600,
    };
  }

  // Step 4: Refresh token rotation
  async refresh(refreshToken: string) {
    const tokenHash = this.hashToken(refreshToken);

    return this.prisma.$transaction(async (tx) => {
      const session = await tx.refreshSession.findUnique({
        where: { tokenHash },
      });

      if (!session) {
        throw new UnauthorizedException(
          'Invalid refresh token',
        );
      }

      if (
        session.revokedAt ||
        session.expiresAt <= new Date()
      ) {
        throw new UnauthorizedException(
          'Expired or revoked session',
        );
      }

      const user = await tx.user.findUnique({
        where: { id: session.userId },
      });

      if (!user || !user.isActive) {
        throw new UnauthorizedException(
          'Account unavailable',
        );
      }

      // Revoke the old token before issuing a new one
      const revoked = await tx.refreshSession.updateMany({
        where: {
          id: session.id,
          revokedAt: null,
        },
        data: {
          revokedAt: new Date(),
        },
      });

      if (revoked.count !== 1) {
        throw new UnauthorizedException(
          'Session already used',
        );
      }

      const accessToken = await this.jwt.signAsync(
        {
          sub: user.id,
          purpose: 'access',
        },
        { expiresIn: this.accessExpiresIn },
      );

      const newRefreshToken =
        randomBytes(48).toString('hex');

      await tx.refreshSession.create({
        data: {
          userId: user.id,
          tokenHash: this.hashToken(newRefreshToken),
          expiresAt: new Date(
            Date.now() + this.refreshLifetime,
          ),
        },
      });

      return {
        accessToken,
        refreshToken: newRefreshToken,
        tokenType: 'Bearer',
        expiresIn: 600,
      };
    });
  }

  // Step 5: Logout
  async logout(refreshToken: string) {
    const tokenHash = this.hashToken(refreshToken);

    await this.prisma.refreshSession.updateMany({
      where: {
        tokenHash,
        revokedAt: null,
      },
      data: {
        revokedAt: new Date(),
      },
    });

    return { success: true };
  }
}
