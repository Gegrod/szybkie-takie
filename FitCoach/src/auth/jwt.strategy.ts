
import { Injectable, UnauthorizedException } from '@nestjs/common';
import { PassportStrategy } from '@nestjs/passport';
import { ExtractJwt, Strategy } from 'passport-jwt';
import { ConfigService } from '@nestjs/config';

@Injectable()
export class JwtStrategy extends PassportStrategy(Strategy) {
  constructor(config: ConfigService) {
    super({
      jwtFromRequest:
        ExtractJwt.fromAuthHeaderAsBearerToken(),

      ignoreExpiration: false,

      secretOrKey: config.getOrThrow<string>(
        'JWT_ACCESS_SECRET',
      ),

      algorithms: ['HS256'],
    });
  }

  async validate(payload: any) {
    if (
      !payload.sub ||
      payload.purpose !== 'access'
    ) {
      throw new UnauthorizedException();
    }

    return {
      userId: payload.sub,
    };
  }
}
