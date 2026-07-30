from typing import List
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.future import select
from app.repositories.base_repository import BaseRepository
from app.models.user_model import RefreshToken

class TokenRepository(BaseRepository[RefreshToken]):
    def __init__(self, db: AsyncSession):
        super().__init__(RefreshToken, db)

    async def get_by_user_id(self, user_id: int) -> List[RefreshToken]:
        result = await self.db.scalars(select(RefreshToken).where(RefreshToken.user_id == user_id))
        return list(result.all())
        
    async def get_active_by_user_id(self, user_id: int) -> List[RefreshToken]:
        result = await self.db.scalars(select(RefreshToken).where(RefreshToken.user_id == user_id, RefreshToken.revoked == False))
        return list(result.all())

    async def delete_all_for_user(self, user_id: int) -> None:
        tokens = await self.get_by_user_id(user_id)
        for token in tokens:
            await self.db.delete(token)
        await self.db.commit()
